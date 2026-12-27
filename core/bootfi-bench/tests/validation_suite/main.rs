mod amnezia_compat;
mod compat_fallback;
mod core_matrix;

use bootfi_bench::BenchServers;
use bootfi_model::*;

pub(crate) fn build_test_profile(servers: &BenchServers) -> (ProfileConfig, SecretBundle) {
    let mut profile = ProfileConfig {
        kill_switch: KillSwitchMode::Selective,
        ..Default::default()
    };
    profile.nodes.push(NodeConfig {
        id: "wg1".to_string(),
        name: "WireGuard Bench".to_string(),
        enabled: true,
        priority: 10,
        kind: NodeKind::WireGuard(WireGuardConfig {
            endpoint_host: "127.0.0.1".to_string(),
            endpoint_port: servers.wg_udp_addr.port(),
            local_ipv4: Some("10.0.0.2/32".to_string()),
            local_ipv6: None,
            peer_public_key_b64: servers.wg_peer_public_b64.clone(),
            private_key_ref: "wg_priv".to_string(),
            preshared_key_ref: None,
            allowed_ips: vec!["0.0.0.0/0".to_string()],
            keepalive_secs: None,
            mtu: 1280,
            obfuscation: None,
        }),
    });
    profile.nodes.push(NodeConfig {
        id: "socks1".to_string(),
        name: "SOCKS5 NoUDP".to_string(),
        enabled: true,
        priority: 20,
        kind: NodeKind::Socks5(Socks5Config {
            host: "127.0.0.1".to_string(),
            port: servers.socks5_addr.port(),
            username: None,
            password_ref: None,
            udp_associate: false,
            remote_dns: true,
            allow_ipv6: false,
            allow_insecure_plaintext_auth: false,
        }),
    });
    profile.nodes.push(NodeConfig {
        id: "http1".to_string(),
        name: "HTTP CONNECT".to_string(),
        enabled: true,
        priority: 30,
        kind: NodeKind::HttpProxy(HttpProxyConfig {
            host: "127.0.0.1".to_string(),
            port: servers.http_proxy_addr.port(),
            username: None,
            password_ref: None,
            allow_ipv6: false,
            allow_insecure_plaintext_auth: false,
        }),
    });

    profile.app_rules.insert(
        "com.bench.direct".to_string(),
        AppRule {
            kind: AppRuleKind::DirectOnly,
            quality: QualityProfile::Default,
            allow_direct: true,
            allowed_nodes: Vec::new(),
            dns_override: None,
        },
    );
    profile.app_rules.insert(
        "com.bench.protected".to_string(),
        AppRule {
            kind: AppRuleKind::MandatoryTunnel,
            quality: QualityProfile::Default,
            allow_direct: false,
            allowed_nodes: vec!["wg1".to_string()],
            dns_override: None,
        },
    );
    profile.app_rules.insert(
        "com.bench.socks".to_string(),
        AppRule {
            kind: AppRuleKind::MandatoryNode,
            quality: QualityProfile::Default,
            allow_direct: false,
            allowed_nodes: vec!["socks1".to_string()],
            dns_override: None,
        },
    );
    profile.app_rules.insert(
        "com.bench.http".to_string(),
        AppRule {
            kind: AppRuleKind::MandatoryNode,
            quality: QualityProfile::Default,
            allow_direct: false,
            allowed_nodes: vec!["http1".to_string()],
            dns_override: None,
        },
    );

    let mut secrets = SecretBundle::default();
    secrets.insert("wg_priv", &servers.wg_client_private_b64);
    (profile, secrets)
}
