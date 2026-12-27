//! Cloudflare WARP anonymous registration, clean Anycast endpoint scanner,
//! and `WireGuardAwg` / `MasqueH3` tunnel helpers.

use crate::error::TransportError;
use crate::socket::{bind_udp_protected, connect_tcp_protected, SocketProtector};
use crate::tls::{connect_tls_stream, TlsClientProfile};
use base64::Engine as _;
use boringtun::x25519::{PublicKey, StaticSecret};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use zeroize::ZeroizeOnDrop;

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
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ZeroizeOnDrop)]
pub struct WarpRegistration {
    pub private_key_b64: String,
    #[zeroize(skip)]
    pub peer_public_key_b64: String,
    #[zeroize(skip)]
    pub client_id_b64: String,
    #[zeroize(skip)]
    pub local_ipv4: String,
    #[zeroize(skip)]
    pub local_ipv6: String,
    #[zeroize(skip)]
    pub endpoint_host: String,
    #[zeroize(skip)]
    pub endpoint_port: u16,
}

impl fmt::Debug for WarpRegistration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WarpRegistration")
            .field("private_key_b64", &"<redacted>")
            .field("peer_public_key_b64", &self.peer_public_key_b64)
            .field("client_id_b64", &self.client_id_b64)
            .field("local_ipv4", &self.local_ipv4)
            .field("local_ipv6", &self.local_ipv6)
            .field("endpoint_host", &self.endpoint_host)
            .field("endpoint_port", &self.endpoint_port)
            .finish()
    }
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
        Some(a) => {
            if bootfi_model::is_private_or_lan_ip(a.ip())
                && !crate::wss_relay::allow_test_loopback(a.ip())
            {
                return Err(TransportError::InvalidConfig(format!(
                    "WARP api_addr_override IP {} is private/LAN and blocked",
                    a.ip()
                )));
            }
            a
        }
        None => crate::wss_relay::resolve_public_host_protected(
            WARP_API_HOST,
            443,
            true,
            timeout,
            protector,
        )
        .await?
        .into_iter()
        .next()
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
    let head = crate::xhttp::read_http_response_head(&mut tls, timeout, "WARP reg").await?;
    if head.status != 200 {
        return Err(TransportError::Protocol(format!(
            "WARP registration rejected with HTTP {}",
            head.status
        )));
    }
    let body =
        crate::xhttp::read_http_body_bounded(&mut tls, &head, 65_536, timeout, "WARP reg").await?;
    parse_warp_registration_json(&priv_b64, &body)
}

/// Probes candidate WARP Anycast endpoints concurrently with a 148-byte WG Type-1 initiation
/// probe on a connected UDP socket and returns reachable endpoints sorted by ascending RTT (ms).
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
            if sock.connect(addr).await.is_err() {
                return None;
            }
            let started = Instant::now();
            // 148-byte WireGuard Type-1 handshake initiation envelope (no real secret sent).
            let mut probe = [0u8; 148];
            probe[0] = 1;
            if sock.send(&probe).await.is_err() {
                return None;
            }
            let mut buf = [0u8; 128];
            let Ok(Ok(_)) = tokio::time::timeout(timeout, sock.recv(&mut buf)).await else {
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

/// Probes a configured WARP node end-to-end according to its mode (`WireGuardAwg` or `MasqueH3`).
pub async fn probe_warp_node(
    cfg: &bootfi_model::WarpConfig,
    priv_key_b64: Option<&str>,
    tls_profile: &TlsClientProfile,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<u32, TransportError> {
    let started = Instant::now();
    let remote = crate::wss_relay::resolve_public_host_protected(
        &cfg.endpoint_host,
        cfg.endpoint_port,
        cfg.allow_ipv6,
        timeout,
        protector,
    )
    .await?
    .into_iter()
    .next()
    .ok_or_else(|| TransportError::Protocol("WARP endpoint DNS empty".to_string()))?;
    match cfg.mode {
        bootfi_model::WarpMode::WireGuardAwg => {
            let wg = cfg.as_wireguard_config().ok_or_else(|| {
                TransportError::InvalidConfig("WARP WireGuard/AWG credentials missing".to_string())
            })?;
            let priv_k = priv_key_b64.ok_or_else(|| {
                TransportError::Auth("WARP private key missing from SecretBundle".to_string())
            })?;
            let mut secrets = bootfi_model::SecretBundle::default();
            secrets.insert(&wg.private_key_ref, priv_k);
            let tun = crate::wireguard::WireGuardTunnel::new(&wg, &secrets, remote, protector)?;
            tun.send_handshake_initiation().await?;
            let _ = tun.recv_and_decapsulate(timeout).await?;
            Ok(started.elapsed().as_millis() as u32)
        }
        bootfi_model::WarpMode::MasqueH3 => {
            let target: SocketAddr = "1.1.1.1:53"
                .parse()
                .map_err(|_| TransportError::InvalidConfig("invalid probe target".to_string()))?;
            let _ = crate::masque::connect_udp_h3(
                remote,
                "consumer-masque.cloudflareclient.com",
                target,
                None,
                tls_profile,
                timeout,
                protector,
            )
            .await?;
            Ok(started.elapsed().as_millis() as u32)
        }
    }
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

    #[test]
    fn split_endpoint_debug_redaction_and_invalid_json_branches() {
        assert_eq!(
            split_endpoint("162.159.192.1:2408"),
            ("162.159.192.1".to_string(), 2408)
        );
        assert_eq!(
            split_endpoint("[2606:4700:110::1]:1701"),
            ("2606:4700:110::1".to_string(), 1701)
        );
        assert_eq!(split_endpoint("engage.cloudflareclient.com").1, 2408);

        let reg = WarpRegistration {
            private_key_b64: "SUPER_SECRET_PRIV_KEY".to_string(),
            peer_public_key_b64: "PUB".to_string(),
            client_id_b64: "AQID".to_string(),
            local_ipv4: "172.16.0.2/32".to_string(),
            local_ipv6: "2606:4700:110::2/128".to_string(),
            endpoint_host: "162.159.192.1".to_string(),
            endpoint_port: 2408,
        };
        let dbg = format!("{reg:?}");
        assert!(!dbg.contains("SUPER_SECRET_PRIV_KEY"));
        assert!(dbg.contains("<redacted>"));

        assert!(parse_warp_registration_json("k", b"{bad").is_err());
        assert!(parse_warp_registration_json(
            "k",
            br#"{"config":{"peers":[],"interface":{"addresses":{}}}}"#
        )
        .is_err());

        // CIDR preservation and fallback defaults
        let minimal = br#"{"config":{"peers":[{"public_key":"PK"}],"interface":{"addresses":{"v4":"172.16.0.9/32","v6":"2606:4700::9/128"}}}}"#;
        let Ok(parsed) = parse_warp_registration_json("k", minimal) else {
            panic!("minimal parse failed");
        };
        assert_eq!(parsed.local_ipv4, "172.16.0.9/32");
        assert_eq!(parsed.local_ipv6, "2606:4700::9/128");
        assert_eq!(parsed.endpoint_port, 2408);
    }

    #[tokio::test]
    async fn probe_warp_node_handles_missing_creds_and_loopback_udp_timeout() {
        let tls = TlsClientProfile::default();
        let noop = crate::socket::NoopProtector;
        let missing_cfg = bootfi_model::WarpConfig {
            mode: bootfi_model::WarpMode::WireGuardAwg,
            endpoint_host: "127.0.0.1".to_string(),
            endpoint_port: 2408,
            private_key_ref: None,
            peer_public_key_b64: None,
            client_id_b64: None,
            local_ipv4: None,
            local_ipv6: None,
            mtu: 1280,
            obfuscation: None,
            chain_node_id: None,
            allow_ipv6: false,
            udp_enabled: true,
        };
        assert!(
            probe_warp_node(&missing_cfg, None, &tls, Duration::from_millis(100), &noop)
                .await
                .is_err()
        );

        let wg_cfg = bootfi_model::WarpConfig {
            mode: bootfi_model::WarpMode::WireGuardAwg,
            endpoint_host: "127.0.0.1".to_string(),
            endpoint_port: 1,
            private_key_ref: Some("pk".to_string()),
            peer_public_key_b64: Some("bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=".to_string()),
            client_id_b64: Some("AQID".to_string()),
            local_ipv4: Some("172.16.0.2/32".to_string()),
            local_ipv6: None,
            mtu: 1280,
            obfuscation: None,
            chain_node_id: None,
            allow_ipv6: false,
            udp_enabled: true,
        };
        assert!(
            probe_warp_node(&wg_cfg, None, &tls, Duration::from_millis(100), &noop)
                .await
                .is_err()
        );
        let udp_sock = match tokio::net::UdpSocket::bind("127.0.0.1:0").await {
            Ok(s) => s,
            Err(e) => panic!("bind udp: {e}"),
        };
        let port = match udp_sock.local_addr() {
            Ok(a) => a.port(),
            Err(e) => panic!("addr: {e}"),
        };
        let mut wg_loop = wg_cfg;
        wg_loop.endpoint_port = port;
        let priv_b64 = base64::engine::general_purpose::STANDARD.encode([0x42u8; 32]);
        assert!(probe_warp_node(
            &wg_loop,
            Some(&priv_b64),
            &tls,
            Duration::from_millis(120),
            &noop
        )
        .await
        .is_err());
    }
}
