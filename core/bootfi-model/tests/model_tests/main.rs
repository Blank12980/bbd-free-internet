mod core_validation;
mod events_and_telemetry;
mod hardening_and_awg;
mod transports_validation;

use bootfi_model::*;

pub(crate) fn sample_wg_node(id: &str) -> NodeConfig {
    NodeConfig {
        id: id.to_string(),
        name: "WG Primary".to_string(),
        enabled: true,
        priority: 10,
        kind: NodeKind::WireGuard(WireGuardConfig {
            endpoint_host: "vpn.example.com".to_string(),
            endpoint_port: 51820,
            local_ipv4: Some("10.0.0.2/32".to_string()),
            local_ipv6: None,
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
