mod failover_cooldown;
mod policy_eval;
mod routing_and_domain;
mod telemetry_and_invariants;

use bootfi_model::*;
use std::net::{IpAddr, Ipv4Addr};

pub(crate) fn wg_node(id: &str, priority: u32, with_v6: bool) -> NodeConfig {
    NodeConfig {
        id: id.to_string(),
        name: id.to_string(),
        enabled: true,
        priority,
        kind: NodeKind::WireGuard(WireGuardConfig {
            endpoint_host: "wg.example.com".to_string(),
            endpoint_port: 51820,
            local_ipv4: Some("10.0.0.2/32".to_string()),
            local_ipv6: if with_v6 {
                Some("fd00::2/128".to_string())
            } else {
                None
            },
            peer_public_key_b64: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_string(),
            private_key_ref: "wg_priv".to_string(),
            preshared_key_ref: None,
            allowed_ips: vec!["0.0.0.0/0".to_string()],
            keepalive_secs: Some(25),
            mtu: 1280,
            obfuscation: None,
        }),
    }
}

pub(crate) fn https_proxy_node(id: &str, priority: u32) -> NodeConfig {
    NodeConfig {
        id: id.to_string(),
        name: id.to_string(),
        enabled: true,
        priority,
        kind: NodeKind::HttpsProxy(HttpsProxyConfig {
            host: "proxy.example.com".to_string(),
            port: 443,
            sni_override: None,
            username: None,
            password_ref: None,
            allow_ipv6: false,
            allow_classical_curves_fallback: true,
            connect_udp: false,
        }),
    }
}

pub(crate) fn tcp_flow(dst: IpAddr, port: u16) -> FlowKey {
    FlowKey {
        proto: TransportProto::Tcp,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 88, 0, 1)),
        src_port: 50000,
        dst_ip: dst,
        dst_port: port,
    }
}
