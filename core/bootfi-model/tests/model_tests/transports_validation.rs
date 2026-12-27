use super::sample_wg_node;
use bootfi_model::*;

#[test]
fn legacy_v1_profile_json_still_decodes_cleanly() -> Result<(), serde_json::Error> {
    let legacy_json = r#"{
        "schema_version": 1,
        "profile_id": "legacy",
        "name": "Legacy",
        "revision": 3,
        "kill_switch": "selective",
        "scope": {"mode": "all_apps"},
        "default_rule": {"kind": "auto", "quality": "default", "allow_direct": true, "allowed_nodes": []},
        "app_rules": {},
        "nodes": [{"id": "direct", "name": "Direct", "enabled": true, "priority": 100, "kind": {"type": "direct"}}],
        "dns": {"mode": "system_tunnel"},
        "lan_policy": "block",
        "captive_portal_policy": {"mode": "block_until_user_action"},
        "mtu": {"tun_mtu": 1420, "wireguard_mtu": 1280},
        "auto_routing": true,
        "allow_ipv6": true
    }"#;
    let parsed: ProfileConfig = serde_json::from_str(legacy_json)?;
    assert_eq!(parsed.rule_precedence, RulePrecedenceMode::AppRulesFirst);
    assert!(parsed.domain_profiles.is_empty());
    assert!(parsed.smart_dns_catalog.is_empty());
    assert!(parsed.default_rule.dns_override.is_none());
    Ok(())
}

#[test]
fn desync_mode_and_diag_enum_serde_parity() -> Result<(), serde_json::Error> {
    let raw_multi_json = serde_json::to_string(&TcpDesyncMode::RawMultiSplit)?;
    assert_eq!(raw_multi_json, "\"raw_multisplit\"");
    assert_eq!(
        serde_json::from_str::<TcpDesyncMode>("\"raw_multisplit\"")?,
        TcpDesyncMode::RawMultiSplit
    );
    assert_eq!(
        serde_json::from_str::<TcpDesyncMode>("\"raw_multi_split\"")?,
        TcpDesyncMode::RawMultiSplit
    );

    assert_eq!(
        serde_json::to_string(&BlockRootCause::PathDpi16kThrottle)?,
        "\"path_dpi_16k_throttle\""
    );
    assert_eq!(
        serde_json::from_str::<BlockRootCause>("\"path_dpi_16k_throttle\"")?,
        BlockRootCause::PathDpi16kThrottle
    );
    assert_eq!(
        serde_json::from_str::<BlockRootCause>("\"path_dpi16k_throttle\"")?,
        BlockRootCause::PathDpi16kThrottle
    );

    assert_eq!(
        serde_json::to_string(&ServiceCheckStatus::DpiThrottle16k)?,
        "\"dpi_throttle_16k\""
    );
    assert_eq!(
        serde_json::from_str::<ServiceCheckStatus>("\"dpi_throttle_16k\"")?,
        ServiceCheckStatus::DpiThrottle16k
    );
    assert_eq!(
        serde_json::from_str::<ServiceCheckStatus>("\"dpi_throttle16k\"")?,
        ServiceCheckStatus::DpiThrottle16k
    );

    let root_causes = [
        (BlockRootCause::None, "\"none\""),
        (BlockRootCause::DnsPoisoned, "\"dns_poisoned\""),
        (BlockRootCause::PathDpiTls, "\"path_dpi_tls\""),
        (
            BlockRootCause::PathDpi16kThrottle,
            "\"path_dpi_16k_throttle\"",
        ),
        (BlockRootCause::PathIpBlocked, "\"path_ip_blocked\""),
        (BlockRootCause::PathCertMitm, "\"path_cert_mitm\""),
        (BlockRootCause::ServiceGeoBlocked, "\"service_geo_blocked\""),
        (
            BlockRootCause::ServiceWafChallenge,
            "\"service_waf_challenge\"",
        ),
        (
            BlockRootCause::BothPathAndService,
            "\"both_path_and_service\"",
        ),
        (BlockRootCause::ServiceOutage, "\"service_outage\""),
        (BlockRootCause::NetworkOffline, "\"network_offline\""),
    ];
    for (variant, expected) in root_causes {
        assert_eq!(serde_json::to_string(&variant)?, expected);
        assert_eq!(serde_json::from_str::<BlockRootCause>(expected)?, variant);
    }

    let check_statuses = [
        (ServiceCheckStatus::OkDirect, "\"ok_direct\""),
        (ServiceCheckStatus::OkWithDesync, "\"ok_with_desync\""),
        (ServiceCheckStatus::OkViaSmartDns, "\"ok_via_smart_dns\""),
        (ServiceCheckStatus::OkViaProxy, "\"ok_via_proxy\""),
        (ServiceCheckStatus::OkViaRelay, "\"ok_via_relay\""),
        (ServiceCheckStatus::DpiTlsBlock, "\"dpi_tls_block\""),
        (ServiceCheckStatus::DpiThrottle16k, "\"dpi_throttle_16k\""),
        (ServiceCheckStatus::IpTcpBlocked, "\"ip_tcp_blocked\""),
        (ServiceCheckStatus::DnsBlocked, "\"dns_blocked\""),
        (ServiceCheckStatus::CertMitm, "\"cert_mitm\""),
        (ServiceCheckStatus::GeoBlocked, "\"geo_blocked\""),
        (ServiceCheckStatus::WafBlocked, "\"waf_blocked\""),
        (
            ServiceCheckStatus::BothPathAndGeoBlocked,
            "\"both_path_and_geo_blocked\"",
        ),
        (
            ServiceCheckStatus::ServiceUnavailable,
            "\"service_unavailable\"",
        ),
        (ServiceCheckStatus::NetworkOffline, "\"network_offline\""),
    ];
    for (variant, expected) in check_statuses {
        assert_eq!(serde_json::to_string(&variant)?, expected);
        assert_eq!(
            serde_json::from_str::<ServiceCheckStatus>(expected)?,
            variant
        );
    }

    let strategy_methods = [
        (DomainStrategyMethod::Direct, "\"direct\""),
        (DomainStrategyMethod::DpiDesync, "\"dpi_desync\""),
        (DomainStrategyMethod::SmartDns, "\"smart_dns\""),
        (
            DomainStrategyMethod::SmartDnsWithDesync,
            "\"smart_dns_with_desync\"",
        ),
        (DomainStrategyMethod::UserProxy, "\"user_proxy\""),
        (DomainStrategyMethod::WssRelay, "\"wss_relay\""),
        (DomainStrategyMethod::TelegramWs, "\"telegram_ws\""),
    ];
    for (variant, expected) in strategy_methods {
        assert_eq!(serde_json::to_string(&variant)?, expected);
        assert_eq!(
            serde_json::from_str::<DomainStrategyMethod>(expected)?,
            variant
        );
    }

    let diag_modes = [
        (AvailabilityDiagMode::Quick, "\"quick\""),
        (AvailabilityDiagMode::Full, "\"full\""),
        (AvailabilityDiagMode::VerifyOnly, "\"verify_only\""),
    ];
    for (variant, expected) in diag_modes {
        assert_eq!(serde_json::to_string(&variant)?, expected);
        assert_eq!(
            serde_json::from_str::<AvailabilityDiagMode>(expected)?,
            variant
        );
    }
    Ok(())
}

#[test]
fn is_private_or_lan_ip_blocks_zero_net_v4_mapped_and_nat64_lan_addresses() {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    assert!(is_private_or_lan_ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED)));
    assert!(is_private_or_lan_ip(IpAddr::V4(Ipv4Addr::new(0, 1, 2, 3))));
    assert!(is_private_or_lan_ip(IpAddr::V6(Ipv6Addr::UNSPECIFIED)));
    assert!(is_private_or_lan_ip(IpAddr::V6(
        Ipv4Addr::new(127, 0, 0, 1).to_ipv6_mapped()
    )));
    assert!(is_private_or_lan_ip(IpAddr::V6(
        Ipv4Addr::new(10, 0, 0, 1).to_ipv6_mapped()
    )));
    assert!(is_private_or_lan_ip(IpAddr::V6(
        Ipv4Addr::UNSPECIFIED.to_ipv6_mapped()
    )));
    let nat64_loopback = Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, 0x7f00, 0x0001);
    let nat64_rfc1918 = Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, 0x0a00, 0x0001);
    let nat64_local_use = Ipv6Addr::new(0x0064, 0xff9b, 0x0001, 0, 0, 0, 0, 0x0001);
    let nat64_public = Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, 0x0808, 0x0808);
    assert!(is_private_or_lan_ip(IpAddr::V6(nat64_loopback)));
    assert!(is_private_or_lan_ip(IpAddr::V6(nat64_rfc1918)));
    assert!(is_private_or_lan_ip(IpAddr::V6(nat64_local_use)));
    assert!(!is_private_or_lan_ip(IpAddr::V6(nat64_public)));
    assert!(!is_private_or_lan_ip(IpAddr::V6(
        Ipv4Addr::new(8, 8, 8, 8).to_ipv6_mapped()
    )));
    assert!(!is_private_or_lan_ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));
}

#[test]
fn network_none_and_backward_compat_diag_schemas_deserialize() -> Result<(), serde_json::Error> {
    let none_json = serde_json::to_string(&NetworkTransportKind::None)?;
    assert_eq!(none_json, "\"none\"");
    assert_eq!(
        serde_json::from_str::<NetworkTransportKind>("\"none\"")?,
        NetworkTransportKind::None
    );

    // Older AvailabilityDiagRequest JSON without penalized_strategies still parses cleanly.
    let legacy_req: AvailabilityDiagRequest = serde_json::from_str(r#"{"mode":"quick"}"#)?;
    assert!(legacy_req.penalized_strategies.is_empty());

    // Newer penalized_strategies roundtrips cleanly.
    let mut with_pen = AvailabilityDiagRequest::default();
    with_pen
        .penalized_strategies
        .insert("whatsapp".to_string(), vec!["raw_oob".to_string()]);
    let round: AvailabilityDiagRequest = serde_json::from_str(&serde_json::to_string(&with_pen)?)?;
    assert_eq!(
        round.penalized_strategies.get("whatsapp"),
        Some(&vec!["raw_oob".to_string()])
    );

    // Older DiagnosticSnapshot JSON without service_health deserializes with empty map.
    let legacy_snap_json = serde_json::json!({
        "session_id": 1,
        "active": true,
        "network_generation": 2,
        "policy_version": 3,
        "network_identity": "abcd1234abcd1234",
        "active_flows": 0,
        "blocked_flows": 0,
        "total_up_bytes": 0,
        "total_down_bytes": 0,
        "nodes": {},
        "recent_events": []
    });
    let snap: DiagnosticSnapshot = serde_json::from_value(legacy_snap_json)?;
    assert!(snap.service_health.is_empty());
    Ok(())
}

#[test]
fn validate_xhttp_and_xdrive_relays_and_turn3_desync_modes(
) -> Result<(), Box<dyn std::error::Error>> {
    let mut prof = ProfileConfig::default();
    prof.nodes.push(NodeConfig {
        id: "xhttp_1".to_string(),
        name: "XHTTP Relay".to_string(),
        enabled: true,
        priority: 12,
        kind: NodeKind::XhttpRelay(XhttpRelayConfig {
            url: "https://up.example.com/xhttp".to_string(),
            backup_urls: Vec::new(),
            download_url: Some("https://cdn.example.com/dl".to_string()),
            sni_override: None,
            auth_token_ref: Some("xhttp_tok".to_string()),
            desync_mode: TcpDesyncMode::EarlyTwoOob,
            allow_ipv6: false,
            max_packet_up_bytes: DEFAULT_XHTTP_MAX_PACKET_UP_BYTES,
            xmux_max_connections: DEFAULT_XHTTP_XMUX_MAX_CONNECTIONS,
            xmux_max_requests: DEFAULT_XHTTP_XMUX_MAX_REQUESTS,
            http2: false,
            h2_header_fragmentation: false,
        }),
    });
    prof.nodes.push(NodeConfig {
        id: "xdrive_1".to_string(),
        name: "XDRIVE Relay".to_string(),
        enabled: true,
        priority: 13,
        kind: NodeKind::XdriveRelay(XdriveRelayConfig {
            put_url_template: "https://store.example.com/up/{slot}".to_string(),
            get_url_template: "https://store.example.com/dn/{slot}".to_string(),
            delete_url_template: Some("https://store.example.com/dn/{slot}".to_string()),
            sni_override: None,
            auth_token_ref: None,
            desync_mode: TcpDesyncMode::StmsTinySplit,
            allow_ipv6: false,
            slot_count: DEFAULT_XDRIVE_SLOT_COUNT,
            max_chunk_bytes: DEFAULT_XDRIVE_MAX_CHUNK_BYTES,
            poll_interval_ms: DEFAULT_XDRIVE_POLL_INTERVAL_MS,
            storage_mode: XdriveStorageMode::RawTemplate,
            s3_region: None,
            s3_access_key_id: None,
            s3_secret_key_ref: None,
            server_pubkey_hex: None,
        }),
    });
    assert!(validate_profile(&prof, "org.bootfi.android").valid);
    let round: ProfileConfig = serde_json::from_str(&serde_json::to_string(&prof)?)?;
    assert_eq!(round, prof);

    // Reject plain http:// and missing {slot} template.
    if let NodeKind::XhttpRelay(ref mut xr) = prof.nodes[1].kind {
        xr.url = "http://insecure.example.com/xhttp".to_string();
        xr.max_packet_up_bytes = 512;
    }
    if let NodeKind::XdriveRelay(ref mut xd) = prof.nodes[2].kind {
        xd.put_url_template = "https://store.example.com/no-placeholder".to_string();
        xd.slot_count = 1;
    }
    let bad = validate_profile(&prof, "org.bootfi.android");
    assert!(!bad.valid);
    assert!(bad.errors.len() >= 4);

    for (mode, expected) in [
        (TcpDesyncMode::EarlyTwoOob, "\"early_two_oob\""),
        (TcpDesyncMode::TlsRecMicro8, "\"tlsrec_micro_8\""),
        (TcpDesyncMode::TlsRecRandMicro, "\"tlsrec_rand_micro\""),
        (
            TcpDesyncMode::TlsRecSniSplitHold,
            "\"tlsrec_sni_split_hold\"",
        ),
        (TcpDesyncMode::FakeTtlMicroSni, "\"fake_ttl_micro_sni\""),
        (TcpDesyncMode::StmsTinySplit, "\"stms_tiny_split\""),
        (
            TcpDesyncMode::DisorderEarlyTwoOob,
            "\"disorder_early_two_oob\"",
        ),
        (
            TcpDesyncMode::HttpHostMicroSplit,
            "\"http_host_micro_split\"",
        ),
    ] {
        assert_eq!(serde_json::to_string(&mode)?, expected);
        let back: TcpDesyncMode = serde_json::from_str(expected)?;
        assert_eq!(back, mode);
    }
    Ok(())
}

#[test]
fn validate_awg2_wasm_proxypool_and_dnstunnel_configs() -> Result<(), Box<dyn std::error::Error>> {
    // AWG 2.0/3.1 overlapping header range must be rejected; valid range + CPS passes.
    let mut prof = ProfileConfig::default();
    let mut wg = sample_wg_node("awg2");
    if let NodeKind::WireGuard(ref mut inner) = wg.kind {
        inner.obfuscation = Some(AmneziaWgConfig {
            jc: 2,
            jmin: 20,
            jmax: 40,
            s1: 12,
            s2: 18,
            s3: 6,
            s4: 4,
            h1: 1000,
            h1_max: Some(1050),
            h2: 2000,
            h2_max: Some(2050),
            h3: 3000,
            h3_max: Some(3050),
            h4: 4000,
            h4_max: Some(4050),
            i1: Some("<b 0xc000000001><rc 4><t><r 8>".to_string()),
            i2: None,
            i3: None,
            i4: None,
            i5: None,
        });
    }
    prof.nodes.push(wg);
    assert!(validate_profile(&prof, "org.bootfi.android").valid);

    if let NodeKind::WireGuard(ref mut inner) = prof.nodes[1].kind {
        if let Some(ref mut awg) = inner.obfuscation {
            awg.h2 = 1040; // overlaps H1 1000..=1050
            awg.i1 = Some("<bad>".to_string());
        }
    }
    let bad_awg = validate_profile(&prof, "org.bootfi.android");
    assert!(!bad_awg.valid);
    assert!(bad_awg.errors.len() >= 2);

    // WasmTransport, ProxyPool, DnsTunnel validation.
    let mut ext = ProfileConfig::default();
    ext.nodes.push(NodeConfig {
        id: "wasm_1".to_string(),
        name: "WATER Signed".to_string(),
        enabled: true,
        priority: 14,
        kind: NodeKind::WasmTransport(WasmTransportConfig {
            upstream_url: "wss://water.example.com/ws".to_string(),
            module_base64: "AGFzbQEAAAA=".to_string(),
            signature_hex: "aa".repeat(64),
            trusted_signer_pubkeys_hex: vec!["bb".repeat(32)],
            abi_mode: WasmAbiMode::ByteFilter,
            sni_override: None,
            auth_token_ref: None,
            desync_mode: TcpDesyncMode::Auto,
            allow_ipv6: false,
            max_memory_bytes: DEFAULT_WASM_MAX_MEMORY_BYTES,
            fuel_per_call: DEFAULT_WASM_FUEL_PER_CALL,
        }),
    });
    ext.nodes.push(NodeConfig {
        id: "pool_1".to_string(),
        name: "EdgeTunnel Pool".to_string(),
        enabled: true,
        priority: 15,
        kind: NodeKind::ProxyPool(ProxyPoolConfig {
            source_url: "https://pool.example.com/proxyips.txt".to_string(),
            pool_kind: ProxyPoolKind::EdgeTunnel,
            worker_url: Some("wss://worker.example.com/ws".to_string()),
            vless_uuid_ref: None,
            sni_override: None,
            auth_token_ref: None,
            desync_mode: TcpDesyncMode::Auto,
            allow_ipv6: false,
            refresh_interval_secs: DEFAULT_PROXY_POOL_REFRESH_SECS,
            max_entries: DEFAULT_PROXY_POOL_MAX_ENTRIES,
        }),
    });
    ext.nodes.push(NodeConfig {
        id: "dnst_1".to_string(),
        name: "DNS Tunnel".to_string(),
        enabled: true,
        priority: 16,
        kind: NodeKind::DnsTunnel(DnsTunnelConfig {
            domain: "t.example.com".to_string(),
            resolver: "https://dns.quad9.net/dns-query".to_string(),
            transport: DnsTunnelTransport::Doh,
            server_pubkey_hex: "cc".repeat(32),
            max_label_bytes: DEFAULT_DNS_TUNNEL_MAX_LABEL_BYTES,
            max_qname_bytes: DEFAULT_DNS_TUNNEL_MAX_QNAME_BYTES,
            poll_interval_ms: DEFAULT_DNS_TUNNEL_POLL_INTERVAL_MS,
            desync_mode: TcpDesyncMode::Auto,
            allow_ipv6: false,
            resolvers: Vec::new(),
            record_type: DnsTunnelRecordType::Txt,
            protocol: DnsTunnelProtocol::BootfiArq,
        }),
    });
    assert!(validate_profile(&ext, "org.bootfi.android").valid);
    let round: ProfileConfig = serde_json::from_str(&serde_json::to_string(&ext)?)?;
    assert_eq!(round, ext);

    // Legacy WasmTransport JSON without `abi_mode` defaults to ByteFilter; WaterV1 roundtrips.
    let legacy_wasm_json = r#"{
        "upstream_url": "wss://water.example.com/ws",
        "module_base64": "AGFzbQEAAAA=",
        "signature_hex": "aa",
        "trusted_signer_pubkeys_hex": ["bb"]
    }"#;
    let legacy_decoded: WasmTransportConfig = serde_json::from_str(legacy_wasm_json)?;
    assert_eq!(legacy_decoded.abi_mode, WasmAbiMode::ByteFilter);
    let mut water_cfg = legacy_decoded;
    water_cfg.abi_mode = WasmAbiMode::WaterV1;
    let water_json = serde_json::to_string(&water_cfg)?;
    assert!(water_json.contains("\"abi_mode\":\"water_v1\""));
    let water_rt: WasmTransportConfig = serde_json::from_str(&water_json)?;
    assert_eq!(water_rt.abi_mode, WasmAbiMode::WaterV1);
    Ok(())
}

#[test]
fn wave2_vless_and_subscription_pool_roundtrip_and_validate(
) -> Result<(), Box<dyn std::error::Error>> {
    use base64::Engine as _;
    let mut profile = ProfileConfig::default();
    profile.nodes.push(NodeConfig {
        id: "vless_1".to_string(),
        name: "VLESS REALITY".to_string(),
        enabled: true,
        priority: 20,
        kind: NodeKind::Vless(VlessConfig {
            host: "203.0.113.10".to_string(),
            port: 443,
            uuid_ref: "vless_uuid_1".to_string(),
            transport: VlessTransport::Tcp,
            xhttp_mode: XhttpMode::PacketUp,
            path: None,
            host_header: None,
            download_url: None,
            tls: true,
            sni: "cover.example.com".to_string(),
            fingerprint: TlsFingerprintPreset::Firefox,
            sni_push_out: true,
            reality_public_key_b64: Some(
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x42u8; 32]),
            ),
            reality_short_id_hex: Some("aabbccdd".to_string()),
            flow: None,
            desync_mode: TcpDesyncMode::Auto,
            xmux_max_connections: 2,
            xmux_max_requests: 600,
            allow_ipv6: false,
            udp_enabled: true,
        }),
    });
    profile.nodes.push(NodeConfig {
        id: "sub_pool".to_string(),
        name: "Sub Pool".to_string(),
        enabled: true,
        priority: 21,
        kind: NodeKind::ProxyPool(ProxyPoolConfig {
            source_url: "https://sub.example.com/list.txt".to_string(),
            pool_kind: ProxyPoolKind::SubscriptionUriList,
            worker_url: None,
            vless_uuid_ref: Some("vless_uuid_1".to_string()),
            sni_override: None,
            auth_token_ref: None,
            desync_mode: TcpDesyncMode::Auto,
            allow_ipv6: false,
            refresh_interval_secs: DEFAULT_PROXY_POOL_REFRESH_SECS,
            max_entries: DEFAULT_PROXY_POOL_MAX_ENTRIES,
        }),
    });
    assert!(validate_profile(&profile, "org.bootfi.android").valid);
    let json = serde_json::to_string(&profile)?;
    let round: ProfileConfig = serde_json::from_str(&json)?;
    assert_eq!(round, profile);
    Ok(())
}

#[test]
fn wave3_hysteria2_warp_trusttunnel_anytls_roundtrip_and_validate(
) -> Result<(), Box<dyn std::error::Error>> {
    let mut profile = ProfileConfig::default();
    profile.nodes.push(NodeConfig {
        id: "hy2_1".to_string(),
        name: "Hysteria2".to_string(),
        enabled: true,
        priority: 30,
        kind: NodeKind::Hysteria2(Hysteria2Config {
            host: "203.0.113.20".to_string(),
            port: 443,
            port_hopping: Some("20000-20099,30000".to_string()),
            password_ref: "hy2_pw".to_string(),
            salamander_password_ref: Some("hy2_sal".to_string()),
            sni: "hy2.example.com".to_string(),
            pin_sha256_hex: Some("ab".repeat(32)),
            insecure: false,
            up_mbps: 20,
            down_mbps: 100,
            allow_ipv6: false,
            udp_enabled: true,
        }),
    });
    profile.nodes.push(NodeConfig {
        id: "warp_1".to_string(),
        name: "WARP".to_string(),
        enabled: true,
        priority: 31,
        kind: NodeKind::Warp(WarpConfig {
            mode: WarpMode::WireGuardAwg,
            endpoint_host: "162.159.192.1".to_string(),
            endpoint_port: 2408,
            private_key_ref: Some("warp_priv".to_string()),
            peer_public_key_b64: Some("bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=".to_string()),
            client_id_b64: Some("AQID".to_string()),
            local_ipv4: Some("172.16.0.2/32".to_string()),
            local_ipv6: Some("2606:4700:110::2/128".to_string()),
            mtu: 1280,
            obfuscation: None,
            chain_node_id: None,
            allow_ipv6: true,
            udp_enabled: true,
        }),
    });
    profile.nodes.push(NodeConfig {
        id: "tt_1".to_string(),
        name: "TrustTunnel".to_string(),
        enabled: true,
        priority: 32,
        kind: NodeKind::TrustTunnel(TrustTunnelConfig {
            host: "tt.example.com".to_string(),
            port: 443,
            sni: "tt.example.com".to_string(),
            username: Some("alice".to_string()),
            password_ref: Some("tt_pw".to_string()),
            protocol: TrustTunnelProtocol::Auto,
            allow_ipv6: false,
            udp_enabled: true,
        }),
    });
    profile.nodes.push(NodeConfig {
        id: "at_1".to_string(),
        name: "AnyTLS".to_string(),
        enabled: true,
        priority: 33,
        kind: NodeKind::AnyTls(AnyTlsConfig {
            host: "at.example.com".to_string(),
            port: 443,
            sni: "at.example.com".to_string(),
            password_ref: "at_pw".to_string(),
            padding_scheme: Some("0=30-60".to_string()),
            idle_session_check_interval_secs: 30,
            idle_session_timeout_secs: 30,
            min_idle_session: 1,
            allow_ipv6: false,
            udp_enabled: true,
        }),
    });
    assert!(validate_profile(&profile, "org.bootfi.android").valid);
    let round: ProfileConfig = serde_json::from_str(&serde_json::to_string(&profile)?)?;
    assert_eq!(round, profile);
    Ok(())
}

#[test]
fn wave4_turn_webrtc_dns_xdrive_roundtrip_and_validate() -> Result<(), Box<dyn std::error::Error>> {
    let mut profile = ProfileConfig::default();
    profile.nodes.push(NodeConfig {
        id: "turn_1".to_string(),
        name: "TURN Relay".to_string(),
        enabled: true,
        priority: 40,
        kind: NodeKind::TurnRelay(TurnRelayConfig {
            host: "turn.example.com".to_string(),
            port: 3478,
            transport: TurnTransport::Tls,
            sni: "turn.example.com".to_string(),
            username: "u1".to_string(),
            password_ref: "turn_pw".to_string(),
            peer_addr: "203.0.113.50:51820".to_string(),
            allow_ipv6: false,
        }),
    });
    profile.nodes.push(NodeConfig {
        id: "sfu_1".to_string(),
        name: "WebRTC SFU".to_string(),
        enabled: true,
        priority: 41,
        kind: NodeKind::WebRtcSfu(WebRtcSfuConfig {
            signaling_url: "wss://sfu.example.com/rtc".to_string(),
            mode: WebRtcSfuMode::LiveKitWs,
            sni_override: None,
            auth_token_ref: Some("sfu_tok".to_string()),
            peer_pubkey_hex: Some("dd".repeat(32)),
            frame_pacing_ms: 20,
            allow_ipv6: false,
        }),
    });
    profile.nodes.push(NodeConfig {
        id: "dnst_tcp".to_string(),
        name: "DNS ARQ TCP".to_string(),
        enabled: true,
        priority: 42,
        kind: NodeKind::DnsTunnel(DnsTunnelConfig {
            domain: "t.example.com".to_string(),
            resolver: "1.1.1.1:53".to_string(),
            transport: DnsTunnelTransport::Tcp,
            server_pubkey_hex: "cc".repeat(32),
            max_label_bytes: DEFAULT_DNS_TUNNEL_MAX_LABEL_BYTES,
            max_qname_bytes: DEFAULT_DNS_TUNNEL_MAX_QNAME_BYTES,
            poll_interval_ms: DEFAULT_DNS_TUNNEL_POLL_INTERVAL_MS,
            desync_mode: TcpDesyncMode::Auto,
            allow_ipv6: false,
            resolvers: vec!["8.8.8.8:53".to_string()],
            record_type: DnsTunnelRecordType::HttpsSvc,
            protocol: DnsTunnelProtocol::BootfiArq,
        }),
    });
    assert!(validate_profile(&profile, "org.bootfi.android").valid);
    let round: ProfileConfig = serde_json::from_str(&serde_json::to_string(&profile)?)?;
    assert_eq!(round, profile);
    Ok(())
}
