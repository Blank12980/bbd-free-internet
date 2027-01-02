use bootfi_model::{
    DnsConfig, DnsFallbackMode, IpFamily, LocalCompatProfile, NodeConfig, NodeId, NodeKind,
    SecretBundle, TcpDesyncMode,
};
use bootfi_transport::{ProxyTarget, SharedProtector, SocketProtector};
use parking_lot::Mutex;
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use std::time::Duration;

use super::super::caches::*;
use super::super::dns_plan::NodeDnsResolveArgs;
use super::super::dns_resolve_node::*;
use super::super::external_dial::*;
use super::super::types::*;

#[tokio::test]
async fn connect_external_and_resolve_dns_cover_all_node_kinds_on_loopback() {
    use bootfi_model::{
        AnyTlsConfig, DnsTunnelConfig, DnsTunnelProtocol, DnsTunnelRecordType, DnsTunnelTransport,
        HttpProxyConfig, HttpsProxyConfig, Hysteria2Config, PluginNodeConfig, ProxyPoolConfig,
        ProxyPoolKind, Socks5Config, TrustTunnelConfig, TrustTunnelProtocol, TurnRelayConfig,
        TurnTransport, VlessConfig, VlessTransport, WarpConfig, WarpMode, WasmAbiMode,
        WasmTransportConfig, WebRtcSfuConfig, WebRtcSfuMode, WssRelayConfig, XdriveRelayConfig,
        XdriveStorageMode, XhttpRelayConfig,
    };
    use tokio::net::TcpListener;

    let Ok(tmp_l) = TcpListener::bind("127.0.0.1:0").await else {
        panic!("bind");
    };
    let Ok(closed_port) = tmp_l.local_addr().map(|a| a.port()) else {
        panic!("port");
    };
    drop(tmp_l);
    let closed_sa = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), closed_port);

    let all_nodes = vec![
        NodeConfig::direct_default(),
        NodeConfig {
            id: "lc".into(),
            name: "LC".into(),
            enabled: true,
            priority: 2,
            kind: NodeKind::LocalCompat(LocalCompatProfile::default()),
        },
        NodeConfig {
            id: "s5".into(),
            name: "S5".into(),
            enabled: true,
            priority: 3,
            kind: NodeKind::Socks5(Socks5Config {
                host: "127.0.0.1".into(),
                port: closed_port,
                username: Some("u".into()),
                password_ref: Some("pw".into()),
                udp_associate: true,
                remote_dns: true,
                allow_ipv6: false,
                allow_insecure_plaintext_auth: true,
            }),
        },
        NodeConfig {
            id: "hp".into(),
            name: "HP".into(),
            enabled: true,
            priority: 4,
            kind: NodeKind::HttpProxy(HttpProxyConfig {
                host: "127.0.0.1".into(),
                port: closed_port,
                username: Some("u".into()),
                password_ref: Some("pw".into()),
                allow_ipv6: false,
                allow_insecure_plaintext_auth: true,
            }),
        },
        NodeConfig {
            id: "hsp".into(),
            name: "HSP".into(),
            enabled: true,
            priority: 5,
            kind: NodeKind::HttpsProxy(HttpsProxyConfig {
                host: "127.0.0.1".into(),
                port: closed_port,
                sni_override: None,
                username: None,
                password_ref: None,
                allow_ipv6: false,
                allow_classical_curves_fallback: true,
                connect_udp: false,
            }),
        },
        NodeConfig {
            id: "wss".into(),
            name: "WSS".into(),
            enabled: true,
            priority: 6,
            kind: NodeKind::WssRelay(WssRelayConfig {
                url: format!("ws://127.0.0.1:{closed_port}/t"),
                backup_urls: Vec::new(),
                sni_override: None,
                auth_token_ref: None,
                desync_mode: TcpDesyncMode::Auto,
                allow_ipv6: false,
            }),
        },
        NodeConfig {
            id: "xh".into(),
            name: "XH".into(),
            enabled: true,
            priority: 7,
            kind: NodeKind::XhttpRelay(XhttpRelayConfig {
                url: format!("http://127.0.0.1:{closed_port}/up"),
                backup_urls: Vec::new(),
                download_url: None,
                sni_override: None,
                auth_token_ref: None,
                desync_mode: TcpDesyncMode::Auto,
                allow_ipv6: false,
                max_packet_up_bytes: 1024,
                xmux_max_connections: 1,
                xmux_max_requests: 10,
                http2: false,
                h2_header_fragmentation: false,
            }),
        },
        NodeConfig {
            id: "xd".into(),
            name: "XD".into(),
            enabled: true,
            priority: 8,
            kind: NodeKind::XdriveRelay(XdriveRelayConfig {
                put_url_template: format!("http://127.0.0.1:{closed_port}/up/{{slot}}"),
                get_url_template: format!("http://127.0.0.1:{closed_port}/dn/{{slot}}"),
                delete_url_template: None,
                sni_override: None,
                auth_token_ref: None,
                desync_mode: TcpDesyncMode::Auto,
                allow_ipv6: false,
                slot_count: 2,
                max_chunk_bytes: 512,
                poll_interval_ms: 50,
                storage_mode: XdriveStorageMode::RawTemplate,
                s3_region: None,
                s3_access_key_id: None,
                s3_secret_key_ref: None,
                server_pubkey_hex: None,
            }),
        },
        NodeConfig {
            id: "vl".into(),
            name: "VL".into(),
            enabled: true,
            priority: 9,
            kind: NodeKind::Vless(VlessConfig {
                host: "127.0.0.1".into(),
                port: closed_port,
                uuid_ref: "uuid".into(),
                transport: VlessTransport::Tcp,
                xhttp_mode: bootfi_model::XhttpMode::PacketUp,
                path: None,
                host_header: None,
                download_url: None,
                tls: false,
                sni: "127.0.0.1".into(),
                fingerprint: bootfi_model::TlsFingerprintPreset::Default,
                sni_push_out: false,
                reality_public_key_b64: None,
                reality_short_id_hex: None,
                flow: None,
                desync_mode: TcpDesyncMode::Auto,
                xmux_max_connections: 1,
                xmux_max_requests: 100,
                allow_ipv6: false,
                udp_enabled: false,
            }),
        },
        NodeConfig {
            id: "hy".into(),
            name: "HY".into(),
            enabled: true,
            priority: 10,
            kind: NodeKind::Hysteria2(Hysteria2Config {
                host: "127.0.0.1".into(),
                port: closed_port,
                port_hopping: None,
                sni: "127.0.0.1".into(),
                password_ref: "pw".into(),
                salamander_password_ref: None,
                insecure: false,
                pin_sha256_hex: None,
                up_mbps: 10,
                down_mbps: 10,
                allow_ipv6: false,
                udp_enabled: false,
            }),
        },
        NodeConfig {
            id: "tt".into(),
            name: "TT".into(),
            enabled: true,
            priority: 11,
            kind: NodeKind::TrustTunnel(TrustTunnelConfig {
                host: "127.0.0.1".into(),
                port: closed_port,
                sni: "127.0.0.1".into(),
                username: None,
                password_ref: None,
                protocol: TrustTunnelProtocol::Http2,
                allow_ipv6: false,
                udp_enabled: false,
            }),
        },
        NodeConfig {
            id: "at".into(),
            name: "AT".into(),
            enabled: true,
            priority: 12,
            kind: NodeKind::AnyTls(AnyTlsConfig {
                host: "127.0.0.1".into(),
                port: closed_port,
                sni: "127.0.0.1".into(),
                password_ref: "pw".into(),
                padding_scheme: None,
                idle_session_check_interval_secs: 30,
                idle_session_timeout_secs: 30,
                min_idle_session: 0,
                allow_ipv6: false,
                udp_enabled: false,
            }),
        },
        NodeConfig {
            id: "warp".into(),
            name: "WARP".into(),
            enabled: true,
            priority: 13,
            kind: NodeKind::Warp(WarpConfig {
                mode: WarpMode::MasqueH3,
                endpoint_host: "127.0.0.1".into(),
                endpoint_port: closed_port,
                private_key_ref: None,
                peer_public_key_b64: None,
                client_id_b64: None,
                local_ipv4: None,
                local_ipv6: None,
                mtu: 1280,
                chain_node_id: None,
                obfuscation: None,
                allow_ipv6: false,
                udp_enabled: false,
            }),
        },
        NodeConfig {
            id: "turn".into(),
            name: "TURN".into(),
            enabled: true,
            priority: 14,
            kind: NodeKind::TurnRelay(TurnRelayConfig {
                host: "127.0.0.1".into(),
                port: closed_port,
                transport: TurnTransport::Tcp,
                sni: "127.0.0.1".into(),
                username: "u".into(),
                password_ref: "pw".into(),
                peer_addr: "127.0.0.1:9".into(),
                allow_ipv6: false,
            }),
        },
        NodeConfig {
            id: "sfu".into(),
            name: "SFU".into(),
            enabled: true,
            priority: 15,
            kind: NodeKind::WebRtcSfu(WebRtcSfuConfig {
                signaling_url: format!("wss://127.0.0.1:{closed_port}/sfu"),
                mode: WebRtcSfuMode::LiveKitWs,
                sni_override: None,
                auth_token_ref: None,
                peer_pubkey_hex: None,
                frame_pacing_ms: 20,
                allow_ipv6: false,
            }),
        },
        NodeConfig {
            id: "dt".into(),
            name: "DT".into(),
            enabled: true,
            priority: 16,
            kind: NodeKind::DnsTunnel(DnsTunnelConfig {
                domain: "t.example".into(),
                resolver: format!("127.0.0.1:{closed_port}"),
                transport: DnsTunnelTransport::Udp,
                server_pubkey_hex: "00".repeat(32),
                max_label_bytes: 32,
                max_qname_bytes: 200,
                poll_interval_ms: 50,
                desync_mode: TcpDesyncMode::Auto,
                allow_ipv6: false,
                resolvers: Vec::new(),
                record_type: DnsTunnelRecordType::Txt,
                protocol: DnsTunnelProtocol::BootfiArq,
            }),
        },
        NodeConfig {
            id: "wt".into(),
            name: "WT".into(),
            enabled: true,
            priority: 17,
            kind: NodeKind::WasmTransport(WasmTransportConfig {
                upstream_url: format!("wss://127.0.0.1:{closed_port}/wt"),
                module_base64: "bad".into(),
                signature_hex: "00".repeat(64),
                trusted_signer_pubkeys_hex: vec!["00".repeat(32)],
                abi_mode: WasmAbiMode::ByteFilter,
                sni_override: None,
                auth_token_ref: None,
                desync_mode: TcpDesyncMode::Auto,
                allow_ipv6: false,
                max_memory_bytes: 128 * 1024,
                fuel_per_call: 10_000,
            }),
        },
        NodeConfig {
            id: "pp".into(),
            name: "PP".into(),
            enabled: true,
            priority: 18,
            kind: NodeKind::ProxyPool(ProxyPoolConfig {
                source_url: format!("https://127.0.0.1:{closed_port}/list"),
                pool_kind: ProxyPoolKind::ProxyIp,
                worker_url: None,
                vless_uuid_ref: None,
                sni_override: None,
                auth_token_ref: None,
                desync_mode: TcpDesyncMode::Auto,
                allow_ipv6: false,
                refresh_interval_secs: 600,
                max_entries: 4,
            }),
        },
        NodeConfig {
            id: "plug".into(),
            name: "PLUG".into(),
            enabled: true,
            priority: 19,
            kind: NodeKind::Plugin(PluginNodeConfig {
                plugin_id: "missing.plugin".into(),
                config_json: String::new(),
                secret_refs: BTreeMap::new(),
                supports_tcp: true,
                supports_udp: false,
                is_encrypted_tunnel: false,
                allow_ipv6: false,
                remote_dns: false,
                desync_mode: TcpDesyncMode::Auto,
            }),
        },
    ];

    struct RejectProtector;
    impl SocketProtector for RejectProtector {
        fn protect(&self, _fd: i32) -> std::io::Result<()> {
            Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "rejected",
            ))
        }
    }
    let prot: SharedProtector = Arc::new(bootfi_transport::socket::NoopProtector);
    let reject_prot: SharedProtector = Arc::new(RejectProtector);
    let secrets = SecretBundle::default();
    let gfe_cache = RuntimeVipFailover::default();
    let doh_cache = DohWinnerCache::default();
    let pool_caches: Arc<Mutex<HashMap<NodeId, Arc<bootfi_transport::ProxyIpPoolCache>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let reg = Arc::new(bootfi_plugin_host::PluginRegistry::new());
    let epoch = AtomicU64::new(1);
    let stacked = StackedBindingOverrides::default();
    let target = ProxyTarget::SocketAddr(closed_sa);
    let Ok(dns_q) = bootfi_transport::build_dns_query(0x1111, "example.com", 1) else {
        panic!("dns_q");
    };
    let dns_cfg = DnsConfig::DoH {
        url: format!("https://127.0.0.1:{closed_port}/dns-query"),
        bootstrap_ips: vec!["127.0.0.1".into()],
        fallback_mode: DnsFallbackMode::Strict,
        backup_doh: Vec::new(),
        allow_plain_udp_fallback: false,
    };

    for node in &all_nodes {
        let p_use = if matches!(
            node.kind,
            NodeKind::DnsTunnel(_)
                | NodeKind::ProxyPool(_)
                | NodeKind::Warp(_)
                | NodeKind::Hysteria2(_)
        ) {
            &reject_prot
        } else {
            &prot
        };
        let _ = tokio::time::timeout(
            Duration::from_millis(600),
            connect_external_or_direct(ExternalDialArgs {
                node,
                target: &target,
                eff_family: IpFamily::V4,
                has_ipv6: false,
                secrets: &secrets,
                extra_roots: &[],
                attempt_timeout: Duration::from_millis(250),
                protector: p_use,
                gfe_domain_hint: Some("example.com"),
                gfe_cache: &gfe_cache,
                stacked: &stacked,
                ngen: 1,
            }),
        )
        .await;

        let _ = tokio::time::timeout(
            Duration::from_millis(600),
            resolve_dns_over_node_checked_with_plugins(NodeDnsResolveArgs {
                node,
                dns_cfg: &dns_cfg,
                query: &dns_q,
                fallback_dns: closed_sa,
                secrets: &secrets,
                timeout: Duration::from_millis(250),
                extra_roots: &[],
                net_gen: 1,
                policy_ver: 1,
                doh_cache: &doh_cache,
                doh_pool: None,
                pool_caches: &pool_caches,
                plugin_registry: &reg,
                live_epoch: &epoch,
                expected_epoch: 1,
                allow_ipv6: false,
                protector: Arc::clone(p_use),
            }),
        )
        .await;
    }
}
