//! JNI boundary between Android Kotlin service (`org.bootfi.android.nativebridge.NativeEngine`)
//! and the Rust BootFI core. Every entry point is panic-shielded and multi-session safe.

use bootfi_model::{
    FailureClass, LocalCompatProfile, NetworkState, NodeConfig, NodeKind, ProfileConfig,
    SecretBundle, TcpDesyncMode, SUPPORTED_PREVIEW_SCHEMA_VERSION,
};
use bootfi_transport::{SharedProtector, SocketProtector, TlsClientProfile, WAVE1_STRATEGIES};
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use crate::compat_probe::*;
use crate::compat_probe_service::*;
use crate::node_probe::*;
use crate::plugin_handlers::*;
use crate::session_handlers::*;

use bootfi_model::{
    AnyTlsConfig, DnsTunnelConfig, DnsTunnelProtocol, DnsTunnelRecordType, DnsTunnelTransport,
    HttpsProxyConfig, Hysteria2Config, PluginNodeConfig, ProxyPoolConfig, ProxyPoolKind,
    TlsFingerprintPreset, TrustTunnelConfig, TrustTunnelProtocol, TurnRelayConfig, TurnTransport,
    VlessConfig, VlessTransport, WasmAbiMode, WasmTransportConfig, WebRtcSfuConfig, WebRtcSfuMode,
    WireGuardConfig, WssRelayConfig, XdriveRelayConfig, XdriveStorageMode, XhttpRelayConfig,
};
use tokio::net::TcpListener;

#[tokio::test]
async fn extra_jni_probe_and_plugin_branches_lift_coverage_above_50pct() {
    use bootfi_model::{WarpConfig, WarpMode};
    use bootfi_plugin_api::{
        BootfiPlugin, PluginError, PluginManifest, PluginProbeRequest, PluginProbeResponse,
    };
    use bootfi_plugin_host::PluginRegistry;

    struct RejectProtector;
    impl SocketProtector for RejectProtector {
        fn protect(&self, _fd: i32) -> io::Result<()> {
            Err(io::Error::new(io::ErrorKind::PermissionDenied, "rejected"))
        }
    }
    struct StubPlugin {
        manifest: PluginManifest,
        mode: u8,
    }
    impl BootfiPlugin for StubPlugin {
        fn manifest(&self) -> &PluginManifest {
            &self.manifest
        }
        fn probe_transport(
            &self,
            _req: &PluginProbeRequest,
        ) -> Result<PluginProbeResponse, PluginError> {
            match self.mode {
                0 => Ok(PluginProbeResponse {
                    ok: true,
                    rtt_ms: Some(12),
                    tcp: true,
                    udp: true,
                    ipv4: true,
                    ipv6: false,
                    encrypted: true,
                    remote_dns: true,
                    detail: Some("ok".into()),
                    error: None,
                }),
                1 => Ok(PluginProbeResponse {
                    ok: false,
                    detail: Some("backend down".into()),
                    error: None,
                    ..PluginProbeResponse::default()
                }),
                _ => Err(PluginError::Unsupported("probe".into())),
            }
        }
    }

    let noop: SharedProtector = Arc::new(bootfi_transport::NoopProtector);
    let reject: SharedProtector = Arc::new(RejectProtector);
    let loop_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let tls = TlsClientProfile::default();
    let compat = LocalCompatProfile::default();

    // handle_preview_route error branches
    assert!(handle_preview_route(0, "{bad").contains("invalid preview request"));
    let missing_prof = serde_json::json!({
        "preview_schema_version": SUPPORTED_PREVIEW_SCHEMA_VERSION,
        "source": "draft_profile",
        "own_package_name": "org.bootfi.android",
        "owner": { "kind": "unknown_uid" },
        "proto": "tcp",
        "destination": "public_v4",
        "dst_port": 443,
        "now_ms": 1000,
        "network": NetworkState::default()
    })
    .to_string();
    assert!(handle_preview_route(0, &missing_prof).contains("missing_draft_profile"));
    let missing_sess = serde_json::json!({
        "preview_schema_version": SUPPORTED_PREVIEW_SCHEMA_VERSION,
        "source": "active_session",
        "own_package_name": "org.bootfi.android",
        "owner": { "kind": "unknown_uid" },
        "proto": "tcp",
        "destination": "public_v4",
        "dst_port": 443,
        "now_ms": 1000,
        "network": NetworkState::default()
    })
    .to_string();
    assert!(handle_preview_route(999_999_123, &missing_sess).contains("not active"));

    // resolve_host_ips_protected_doh literal branches
    assert_eq!(
        resolve_host_ips_protected_doh("1.1.1.1", &tls, &reject).await,
        vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))]
    );
    assert!(resolve_host_ips_protected_doh("127.0.0.1", &tls, &reject)
        .await
        .is_empty());

    // probe_compat_service: DNS fail + WS relay fallback + CF proxy flag (fast via RejectProtector)
    let dns_fail = probe_compat_service(
        "LAN",
        "127.0.0.1",
        false,
        false,
        &compat,
        Arc::clone(&reject),
    )
    .await;
    assert!(!dns_fail.ok);
    assert_eq!(dns_fail.detail.as_deref(), Some("DNS lookup failed"));

    let mut ws_compat = compat.clone();
    ws_compat.desync_mode = TcpDesyncMode::RawSplit;
    ws_compat.telegram_ws_relay_url = Some("ws://127.0.0.1:443/relay".into());
    ws_compat.telegram_cf_proxy_enabled = true;
    ws_compat
        .sni_strategy_map
        .insert("telegram".into(), TcpDesyncMode::RawSplit);
    let ws_fail = probe_compat_service(
        "Telegram",
        "kws2.web.telegram.org",
        false,
        true,
        &ws_compat,
        Arc::clone(&reject),
    )
    .await;
    assert!(!ws_fail.ok);

    // test_single_compat_service_attempt against a loopback EOF listener
    let Ok(eof_l) = TcpListener::bind("127.0.0.1:0").await else {
        panic!("bind eof");
    };
    let Ok(eof_port) = eof_l.local_addr().map(|a| a.port()) else {
        panic!("eof port");
    };
    let eof_srv = tokio::spawn(async move {
        while let Ok((s, _)) = eof_l.accept().await {
            drop(s);
        }
    });
    for (host, body, ws, strat) in [
        ("gateway.discord.gg", false, false, None),
        ("www.youtube.com", true, false, Some(WAVE1_STRATEGIES[0])),
        ("mmg.whatsapp.net", false, false, None),
        (
            "kws2.web.telegram.org",
            false,
            true,
            Some(WAVE1_STRATEGIES[0]),
        ),
    ] {
        let res = test_single_compat_service_attempt(
            CompatServiceProbeTarget {
                ip: loop_ip,
                port: eof_port,
                host: host.into(),
                compat: compat.clone(),
                strategy: strat,
                check_body: body,
                check_ws: ws,
            },
            &tls,
            noop.as_ref(),
        )
        .await;
        assert!(res.is_err());
    }
    eof_srv.abort();

    // Closed port for instant failure across all NodeKind probe branches
    let Ok(tmp_l) = TcpListener::bind("127.0.0.1:0").await else {
        panic!("bind closed");
    };
    let Ok(closed_port) = tmp_l.local_addr().map(|a| a.port()) else {
        panic!("closed port");
    };
    drop(tmp_l);

    let empty_secrets = SecretBundle::default();
    let mut full_secrets = SecretBundle::default();
    full_secrets.insert("pw", "secret-pw");
    full_secrets.insert("tok", "secret-tok");
    full_secrets.insert("s3_sec", "secret-s3");
    full_secrets.insert("uuid", "11111111-2222-3333-4444-555555555555");
    full_secrets.insert("wg_priv", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");

    // Missing-secret Auth error branches
    let missing_secret_nodes = vec![
        NodeConfig {
            id: "hsp_m".into(),
            name: "HSPM".into(),
            enabled: true,
            priority: 1,
            kind: NodeKind::HttpsProxy(HttpsProxyConfig {
                host: "127.0.0.1".into(),
                port: closed_port,
                sni_override: None,
                username: Some("u".into()),
                password_ref: Some("pw".into()),
                allow_ipv6: false,
                allow_classical_curves_fallback: true,
                connect_udp: true,
            }),
        },
        NodeConfig {
            id: "hy_m".into(),
            name: "HYM".into(),
            enabled: true,
            priority: 2,
            kind: NodeKind::Hysteria2(Hysteria2Config {
                host: "127.0.0.1".into(),
                port: closed_port,
                port_hopping: None,
                sni: "127.0.0.1".into(),
                password_ref: "pw".into(),
                salamander_password_ref: Some("tok".into()),
                insecure: false,
                pin_sha256_hex: None,
                up_mbps: 10,
                down_mbps: 10,
                allow_ipv6: false,
                udp_enabled: true,
            }),
        },
        NodeConfig {
            id: "at_m".into(),
            name: "ATM".into(),
            enabled: true,
            priority: 3,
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
                udp_enabled: true,
            }),
        },
        NodeConfig {
            id: "tr_m".into(),
            name: "TRM".into(),
            enabled: true,
            priority: 4,
            kind: NodeKind::TurnRelay(TurnRelayConfig {
                host: "127.0.0.1".into(),
                port: closed_port,
                transport: TurnTransport::Tls,
                sni: "127.0.0.1".into(),
                username: "u".into(),
                password_ref: "pw".into(),
                peer_addr: "127.0.0.1:9".into(),
                allow_ipv6: false,
            }),
        },
        NodeConfig {
            id: "vl_m".into(),
            name: "VLM".into(),
            enabled: true,
            priority: 5,
            kind: NodeKind::Vless(VlessConfig {
                host: "127.0.0.1".into(),
                port: closed_port,
                uuid_ref: "uuid".into(),
                transport: VlessTransport::Tcp,
                xhttp_mode: bootfi_model::XhttpMode::PacketUp,
                path: None,
                host_header: None,
                download_url: None,
                tls: true,
                sni: "127.0.0.1".into(),
                fingerprint: TlsFingerprintPreset::Default,
                sni_push_out: false,
                reality_public_key_b64: None,
                reality_short_id_hex: None,
                flow: None,
                desync_mode: TcpDesyncMode::Auto,
                xmux_max_connections: 1,
                xmux_max_requests: 100,
                allow_ipv6: false,
                udp_enabled: true,
            }),
        },
    ];
    for n in &missing_secret_nodes {
        let r = probe_node_async_with_plugins(n, &empty_secrets, Arc::clone(&noop), None).await;
        assert!(!r.ok);
        assert_eq!(r.failure_class, Some(FailureClass::Auth), "node {}", n.id);
    }

    // All remaining NodeKinds with secrets present against closed loopback port
    let secret_nodes = vec![
        NodeConfig {
            id: "wg".into(),
            name: "WG".into(),
            enabled: true,
            priority: 1,
            kind: NodeKind::WireGuard(WireGuardConfig {
                endpoint_host: "127.0.0.1".into(),
                endpoint_port: closed_port,
                local_ipv4: Some("10.0.0.2/32".into()),
                local_ipv6: None,
                peer_public_key_b64: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
                private_key_ref: "wg_priv".into(),
                preshared_key_ref: None,
                allowed_ips: vec!["0.0.0.0/0".into()],
                keepalive_secs: Some(25),
                mtu: 1280,
                obfuscation: None,
            }),
        },
        NodeConfig {
            id: "hsp".into(),
            name: "HSP".into(),
            enabled: true,
            priority: 2,
            kind: NodeKind::HttpsProxy(HttpsProxyConfig {
                host: "127.0.0.1".into(),
                port: closed_port,
                sni_override: Some("example.com".into()),
                username: Some("u".into()),
                password_ref: Some("pw".into()),
                allow_ipv6: false,
                allow_classical_curves_fallback: true,
                connect_udp: true,
            }),
        },
        NodeConfig {
            id: "wss_tok".into(),
            name: "WSS".into(),
            enabled: true,
            priority: 3,
            kind: NodeKind::WssRelay(WssRelayConfig {
                url: format!("wss://127.0.0.1:{closed_port}/t"),
                backup_urls: Vec::new(),
                sni_override: None,
                auth_token_ref: Some("tok".into()),
                desync_mode: TcpDesyncMode::Auto,
                allow_ipv6: false,
            }),
        },
        NodeConfig {
            id: "xh_tok".into(),
            name: "XH".into(),
            enabled: true,
            priority: 4,
            kind: NodeKind::XhttpRelay(XhttpRelayConfig {
                url: format!("http://127.0.0.1:{closed_port}/up"),
                backup_urls: Vec::new(),
                download_url: None,
                sni_override: None,
                auth_token_ref: Some("tok".into()),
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
            id: "xd_s3".into(),
            name: "XDS3".into(),
            enabled: true,
            priority: 5,
            kind: NodeKind::XdriveRelay(XdriveRelayConfig {
                put_url_template: format!("http://127.0.0.1:{closed_port}/up/{{slot}}"),
                get_url_template: format!("http://127.0.0.1:{closed_port}/dn/{{slot}}"),
                delete_url_template: None,
                sni_override: None,
                auth_token_ref: Some("tok".into()),
                desync_mode: TcpDesyncMode::Auto,
                allow_ipv6: false,
                slot_count: 2,
                max_chunk_bytes: 512,
                poll_interval_ms: 50,
                storage_mode: XdriveStorageMode::S3SigV4,
                s3_region: Some("us-east-1".into()),
                s3_access_key_id: Some("AKIAEXAMPLE".into()),
                s3_secret_key_ref: Some("s3_sec".into()),
                server_pubkey_hex: None,
            }),
        },
        NodeConfig {
            id: "wt".into(),
            name: "WT".into(),
            enabled: true,
            priority: 6,
            kind: NodeKind::WasmTransport(WasmTransportConfig {
                upstream_url: format!("wss://127.0.0.1:{closed_port}/wt"),
                module_base64: "AGFzbQEAAAA=".into(),
                signature_hex: "00".repeat(64),
                trusted_signer_pubkeys_hex: vec!["00".repeat(32)],
                abi_mode: WasmAbiMode::ByteFilter,
                sni_override: None,
                auth_token_ref: Some("tok".into()),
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
            priority: 7,
            kind: NodeKind::ProxyPool(ProxyPoolConfig {
                source_url: format!("http://127.0.0.1:{closed_port}/list"),
                pool_kind: ProxyPoolKind::HttpProxyList,
                worker_url: None,
                vless_uuid_ref: Some("uuid".into()),
                sni_override: None,
                auth_token_ref: Some("tok".into()),
                desync_mode: TcpDesyncMode::Auto,
                allow_ipv6: false,
                refresh_interval_secs: 600,
                max_entries: 4,
            }),
        },
        NodeConfig {
            id: "dt".into(),
            name: "DT".into(),
            enabled: true,
            priority: 8,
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
            id: "hy".into(),
            name: "HY".into(),
            enabled: true,
            priority: 9,
            kind: NodeKind::Hysteria2(Hysteria2Config {
                host: "127.0.0.1".into(),
                port: closed_port,
                port_hopping: None,
                sni: "127.0.0.1".into(),
                password_ref: "pw".into(),
                salamander_password_ref: Some("tok".into()),
                insecure: true,
                pin_sha256_hex: Some("aa".repeat(32)),
                up_mbps: 10,
                down_mbps: 10,
                allow_ipv6: false,
                udp_enabled: true,
            }),
        },
        NodeConfig {
            id: "warp_wg".into(),
            name: "WWG".into(),
            enabled: true,
            priority: 10,
            kind: NodeKind::Warp(WarpConfig {
                mode: WarpMode::WireGuardAwg,
                endpoint_host: "127.0.0.1".into(),
                endpoint_port: closed_port,
                private_key_ref: Some("wg_priv".into()),
                peer_public_key_b64: Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into()),
                client_id_b64: None,
                local_ipv4: Some("172.16.0.2/32".into()),
                local_ipv6: None,
                mtu: 1280,
                chain_node_id: None,
                obfuscation: None,
                allow_ipv6: false,
                udp_enabled: true,
            }),
        },
        NodeConfig {
            id: "warp_h3".into(),
            name: "WH3".into(),
            enabled: true,
            priority: 11,
            kind: NodeKind::Warp(WarpConfig {
                mode: WarpMode::MasqueH3,
                endpoint_host: "127.0.0.1".into(),
                endpoint_port: closed_port,
                private_key_ref: Some("wg_priv".into()),
                peer_public_key_b64: None,
                client_id_b64: None,
                local_ipv4: None,
                local_ipv6: None,
                mtu: 1280,
                chain_node_id: None,
                obfuscation: None,
                allow_ipv6: false,
                udp_enabled: true,
            }),
        },
        NodeConfig {
            id: "tt".into(),
            name: "TT".into(),
            enabled: true,
            priority: 12,
            kind: NodeKind::TrustTunnel(TrustTunnelConfig {
                host: "127.0.0.1".into(),
                port: closed_port,
                sni: "127.0.0.1".into(),
                username: Some("u".into()),
                password_ref: Some("pw".into()),
                protocol: TrustTunnelProtocol::Http2,
                allow_ipv6: false,
                udp_enabled: false,
            }),
        },
        NodeConfig {
            id: "at".into(),
            name: "AT".into(),
            enabled: true,
            priority: 13,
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
                udp_enabled: true,
            }),
        },
        NodeConfig {
            id: "tr".into(),
            name: "TR".into(),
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
                auth_token_ref: Some("tok".into()),
                peer_pubkey_hex: Some("aa".repeat(32)),
                frame_pacing_ms: 20,
                allow_ipv6: false,
            }),
        },
        NodeConfig {
            id: "vl".into(),
            name: "VL".into(),
            enabled: true,
            priority: 16,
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
                fingerprint: TlsFingerprintPreset::Default,
                sni_push_out: false,
                reality_public_key_b64: Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into()),
                reality_short_id_hex: Some("0102".into()),
                flow: None,
                desync_mode: TcpDesyncMode::Auto,
                xmux_max_connections: 1,
                xmux_max_requests: 100,
                allow_ipv6: false,
                udp_enabled: true,
            }),
        },
    ];
    for n in &secret_nodes {
        let res = tokio::time::timeout(
            Duration::from_secs(3),
            probe_node_async_with_plugins(n, &full_secrets, Arc::clone(&reject), None),
        )
        .await;
        assert!(res.is_ok(), "timed out on node {}", n.id);
    }

    // Native StubPlugin in PluginRegistry: ok=true, ok=false, Err(Unsupported)
    let reg = Arc::new(PluginRegistry::new());
    for (id, mode) in [("stub.ok", 0u8), ("stub.fail", 1u8), ("stub.err", 2u8)] {
        reg.register_native(Arc::new(StubPlugin {
            manifest: PluginManifest {
                format: bootfi_plugin_api::PLUGIN_BUNDLE_FORMAT.into(),
                abi_version: bootfi_plugin_api::PLUGIN_ABI_VERSION,
                id: id.into(),
                name: id.into(),
                version: "1.0.0".into(),
                author: "test".into(),
                description: "test".into(),
                license: "Apache-2.0".into(),
                homepage: None,
                capabilities: vec![bootfi_plugin_api::PluginCapability::TransportTcp],
                hooks: vec![bootfi_plugin_api::PluginHookKind::TransportTcp],
                config_schema: Vec::new(),
                network_scope: bootfi_plugin_api::PluginNetworkScope::default(),
                limits: bootfi_plugin_api::PluginResourceLimits::default(),
                min_core_version: None,
                wasm_sha256_hex: String::new(),
            },
            mode,
        }));
    }
    let make_pnode = |pid: &str| NodeConfig {
        id: pid.into(),
        name: pid.into(),
        enabled: true,
        priority: 1,
        kind: NodeKind::Plugin(PluginNodeConfig {
            plugin_id: pid.into(),
            config_json: "{}".into(),
            secret_refs: std::collections::BTreeMap::new(),
            supports_tcp: true,
            supports_udp: false,
            is_encrypted_tunnel: true,
            allow_ipv6: false,
            remote_dns: true,
            desync_mode: TcpDesyncMode::Auto,
        }),
    };
    let p_ok = probe_node_async_with_plugins(
        &make_pnode("stub.ok"),
        &empty_secrets,
        Arc::clone(&noop),
        Some(Arc::clone(&reg)),
    )
    .await;
    assert!(p_ok.ok && p_ok.encrypted);
    let p_fail = probe_node_async_with_plugins(
        &make_pnode("stub.fail"),
        &empty_secrets,
        Arc::clone(&noop),
        Some(Arc::clone(&reg)),
    )
    .await;
    assert!(!p_fail.ok);
    assert_eq!(p_fail.error.as_deref(), Some("backend down"));
    let p_err = probe_node_async_with_plugins(
        &make_pnode("stub.err"),
        &empty_secrets,
        Arc::clone(&noop),
        Some(Arc::clone(&reg)),
    )
    .await;
    assert!(!p_err.ok);

    // Additional validate/update plugin JSON error branches
    let def_cfg = serde_json::to_string(&ProfileConfig::default()).unwrap_or_default();
    assert!(
        handle_validate_config_with_trusted_plugins(&def_cfg, "org.bootfi.android", "{bad")
            .contains("valid")
    );
    assert!(
        !handle_update_policy_with_plugins(
            999_999_123,
            &def_cfg,
            r#"{"secrets":{}}"#,
            "",
            "org.bootfi.android"
        )
        .ok
    );
}
