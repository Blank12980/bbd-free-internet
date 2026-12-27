use bootfi_model::*;

#[test]
fn event_ring_telemetry_v2_nano_and_validate_negative_branches() {
    // EventRingBuffer wraparound & zero-capacity clamp
    let mut ring = EventRingBuffer::new(0);
    assert_eq!(ring.snapshot().len(), 0);
    for seq in 0..3u64 {
        ring.push(EngineEvent {
            timestamp_ms: seq,
            session_id: 1,
            network_generation: 1,
            policy_version: 1,
            kind: EngineEventKind::PolicyUpdated {
                policy_version: seq,
            },
        });
    }
    assert_eq!(ring.snapshot().len(), 1);
    assert_eq!(ring.snapshot()[0].timestamp_ms, 2);

    let mut ring2 = EventRingBuffer::new(2);
    for seq in 0..4u64 {
        ring2.push(EngineEvent {
            timestamp_ms: seq,
            session_id: 1,
            network_generation: 1,
            policy_version: 1,
            kind: EngineEventKind::Ready,
        });
    }
    assert_eq!(
        ring2
            .snapshot()
            .iter()
            .map(|e| e.timestamp_ms)
            .collect::<Vec<_>>(),
        vec![2, 3]
    );

    // Telemetry v2 full decision tree
    assert_eq!(compute_rst_latency_ratio(None, Some(10)), None);
    assert_eq!(compute_rst_latency_ratio(Some(10), None), None);
    assert_eq!(compute_rst_latency_ratio(Some(40), Some(10)), Some(0.25));
    let cases = [
        (
            true,
            true,
            false,
            TelemetryDiffOutcome::None,
            None,
            None,
            None,
            false,
            TelemetryRootCauseV2::DnsPoisoned,
        ),
        (
            false,
            true,
            true,
            TelemetryDiffOutcome::None,
            None,
            None,
            Some(16_384),
            false,
            TelemetryRootCauseV2::TspuMidstream16k,
        ),
        (
            false,
            true,
            true,
            TelemetryDiffOutcome::None,
            None,
            Some("timeout"),
            None,
            false,
            TelemetryRootCauseV2::TspuSniDrop,
        ),
        (
            false,
            true,
            true,
            TelemetryDiffOutcome::None,
            None,
            None,
            None,
            true,
            TelemetryRootCauseV2::TspuQuicDrop,
        ),
        (
            false,
            true,
            false,
            TelemetryDiffOutcome::NeutralOkTargetRst,
            None,
            None,
            None,
            false,
            TelemetryRootCauseV2::TspuSniRst,
        ),
        (
            false,
            true,
            false,
            TelemetryDiffOutcome::NeutralOkTargetDrop,
            None,
            None,
            None,
            false,
            TelemetryRootCauseV2::TspuSniDrop,
        ),
        (
            false,
            true,
            false,
            TelemetryDiffOutcome::DomesticOkForeignBlocked,
            None,
            None,
            None,
            false,
            TelemetryRootCauseV2::WhitelistForeignDrop,
        ),
        (
            false,
            true,
            false,
            TelemetryDiffOutcome::TlsOkL7Geo403,
            None,
            None,
            None,
            false,
            TelemetryRootCauseV2::OriginGeoBlock,
        ),
        (
            false,
            true,
            false,
            TelemetryDiffOutcome::BothTcpTimeout,
            None,
            None,
            None,
            false,
            TelemetryRootCauseV2::IpBlackhole,
        ),
        (
            false,
            true,
            false,
            TelemetryDiffOutcome::None,
            Some(0.3),
            Some("conn_reset"),
            None,
            false,
            TelemetryRootCauseV2::TspuSniRst,
        ),
        (
            false,
            true,
            false,
            TelemetryDiffOutcome::None,
            None,
            None,
            Some(16_384),
            false,
            TelemetryRootCauseV2::TspuMidstream16k,
        ),
    ];
    for (dh, df, cf, diff, ratio, fk, br, quic, expected) in cases {
        let (rc, _, _) = classify_root_cause_v2(RootCauseEvidenceV2 {
            dns_hijacked: dh,
            direct_failed: df,
            desync_succeeded_same_tuple: cf,
            diff_outcome: diff,
            rst_latency_ratio: ratio,
            fail_kind: fk,
            bytes_recv: br,
            is_quic: quic,
        });
        assert_eq!(rc, expected);
    }

    // BootFI-Nano inference & NanoNextProbe indices
    for idx in 0..=6usize {
        let _ = NanoNextProbe::from_index(idx);
    }
    let feat = NanoSessionFeatures {
        is_cellular: true,
        is_ipv6: false,
        mtu: 0,
        protocol: IrProtocolContext::Tls,
        ch_bytes: 517,
        syn_ok: true,
        syn_rtt_ms: 40.0,
        fail_or_ttfb_ms: 12.0,
        fail_is_rst: true,
        ..Default::default()
    };
    let pred = infer_bootfi_nano(&feat, RuntimeCaps::ANDROID_NON_ROOT, 5);
    assert!(!pred.top_strategies.is_empty());

    let feat_quic = NanoSessionFeatures {
        protocol: IrProtocolContext::Quic,
        fail_is_timeout: true,
        syn_rtt_ms: f32::NAN,
        fail_or_ttfb_ms: f32::INFINITY,
        ..Default::default()
    };
    let pred_q = infer_bootfi_nano(&feat_quic, RuntimeCaps::ANDROID_NON_ROOT, 5);
    assert!(!pred_q.top_strategies.is_empty());

    // sanitize_imported_profile resets Plugin is_encrypted_tunnel & strips own package
    let mut prof = ProfileConfig {
        scope: ScopeConfig::AllowList {
            packages: ["org.bootfi.android", "com.other"]
                .into_iter()
                .map(String::from)
                .collect(),
        },
        nodes: vec![NodeConfig {
            id: "pl_imp".into(),
            name: "Imported Plugin".into(),
            enabled: true,
            priority: 1,
            kind: NodeKind::Plugin(PluginNodeConfig {
                plugin_id: "org.bootfi.untrusted".into(),
                config_json: String::new(),
                secret_refs: std::collections::BTreeMap::new(),
                supports_tcp: true,
                supports_udp: false,
                is_encrypted_tunnel: true,
                allow_ipv6: false,
                remote_dns: false,
                desync_mode: TcpDesyncMode::Auto,
            }),
        }],
        ..Default::default()
    };
    let sanitized = sanitize_imported_profile(&prof, "org.bootfi.android");
    assert!(matches!(
        &sanitized.scope,
        ScopeConfig::AllowList { packages } if !packages.contains("org.bootfi.android") && packages.contains("com.other")
    ));
    assert!(matches!(
        &sanitized.nodes[0].kind,
        NodeKind::Plugin(p) if !p.is_encrypted_tunnel
    ));
    // Unverified encrypted plugin node rejected by validate_profile, accepted when trusted callback returns true
    assert!(!validate_profile(&prof, "com.other").valid);
    prof.scope = ScopeConfig::AllApps;
    assert!(
        validate_profile_with_plugin_trust(&prof, "org.bootfi.android", |id| id
            == "org.bootfi.untrusted")
        .valid
    );

    // Negative validation across multiple NodeKinds in one profile
    let mut bad = ProfileConfig {
        profile_id: "".into(),
        ..Default::default()
    };
    bad.nodes.push(NodeConfig {
        id: "dup".into(),
        name: "S5".into(),
        enabled: true,
        priority: 1,
        kind: NodeKind::Socks5(Socks5Config {
            host: "".into(),
            port: 0,
            username: Some("u".into()),
            password_ref: None,
            udp_associate: false,
            remote_dns: true,
            allow_ipv6: false,
            allow_insecure_plaintext_auth: false,
        }),
    });
    bad.nodes.push(NodeConfig {
        id: "dup".into(),
        name: "HTTP".into(),
        enabled: true,
        priority: 2,
        kind: NodeKind::HttpProxy(HttpProxyConfig {
            host: "bad\r\nhost".into(),
            port: 0,
            username: Some("u".into()),
            password_ref: None,
            allow_ipv6: false,
            allow_insecure_plaintext_auth: false,
        }),
    });
    bad.nodes.push(NodeConfig {
        id: "hsp_bad".into(),
        name: "HTTPS".into(),
        enabled: true,
        priority: 3,
        kind: NodeKind::HttpsProxy(HttpsProxyConfig {
            host: "".into(),
            port: 0,
            sni_override: Some("bad\nhost".into()),
            username: None,
            password_ref: None,
            allow_ipv6: false,
            allow_classical_curves_fallback: true,
            connect_udp: false,
        }),
    });
    bad.nodes.push(NodeConfig {
        id: "tt_bad".into(),
        name: "TT".into(),
        enabled: true,
        priority: 4,
        kind: NodeKind::TrustTunnel(TrustTunnelConfig {
            host: "".into(),
            port: 0,
            sni: "bad host".into(),
            username: Some("u".into()),
            password_ref: None,
            protocol: TrustTunnelProtocol::Auto,
            allow_ipv6: false,
            udp_enabled: false,
        }),
    });
    bad.nodes.push(NodeConfig {
        id: "at_bad".into(),
        name: "AT".into(),
        enabled: true,
        priority: 5,
        kind: NodeKind::AnyTls(AnyTlsConfig {
            host: "".into(),
            port: 0,
            sni: "bad host".into(),
            password_ref: "".into(),
            padding_scheme: None,
            idle_session_check_interval_secs: 30,
            idle_session_timeout_secs: 30,
            min_idle_session: 0,
            allow_ipv6: false,
            udp_enabled: false,
        }),
    });
    bad.nodes.push(NodeConfig {
        id: "sfu_bad".into(),
        name: "SFU".into(),
        enabled: true,
        priority: 6,
        kind: NodeKind::WebRtcSfu(WebRtcSfuConfig {
            signaling_url: "http://not-tls.example".into(),
            mode: WebRtcSfuMode::LiveKitWs,
            sni_override: Some("bad\nhost".into()),
            auth_token_ref: None,
            peer_pubkey_hex: Some("bad".into()),
            frame_pacing_ms: 0,
            allow_ipv6: false,
        }),
    });
    bad.nodes.push(NodeConfig {
        id: "turn_bad".into(),
        name: "TURN".into(),
        enabled: true,
        priority: 7,
        kind: NodeKind::TurnRelay(TurnRelayConfig {
            host: "".into(),
            port: 0,
            transport: TurnTransport::Tls,
            sni: "".into(),
            username: "".into(),
            password_ref: "".into(),
            peer_addr: "not_an_ip".into(),
            allow_ipv6: false,
        }),
    });
    bad.nodes.push(NodeConfig {
        id: "dns_bad".into(),
        name: "DNST".into(),
        enabled: true,
        priority: 8,
        kind: NodeKind::DnsTunnel(DnsTunnelConfig {
            domain: "".into(),
            resolver: "not_a_socket".into(),
            transport: DnsTunnelTransport::Udp,
            server_pubkey_hex: "bad".into(),
            max_label_bytes: 1,
            max_qname_bytes: 1,
            poll_interval_ms: 1,
            desync_mode: TcpDesyncMode::Auto,
            allow_ipv6: false,
            resolvers: Vec::new(),
            record_type: DnsTunnelRecordType::Txt,
            protocol: DnsTunnelProtocol::BootfiArq,
        }),
    });
    bad.nodes.push(NodeConfig {
        id: "pp_bad".into(),
        name: "PP".into(),
        enabled: true,
        priority: 9,
        kind: NodeKind::ProxyPool(ProxyPoolConfig {
            source_url: "http://insecure.example/list".into(),
            pool_kind: ProxyPoolKind::EdgeTunnel,
            worker_url: None,
            vless_uuid_ref: None,
            sni_override: Some("bad host".into()),
            auth_token_ref: None,
            desync_mode: TcpDesyncMode::Auto,
            allow_ipv6: false,
            refresh_interval_secs: 0,
            max_entries: 0,
        }),
    });
    bad.nodes.push(NodeConfig {
        id: "vless_bad".into(),
        name: "VLESS".into(),
        enabled: true,
        priority: 10,
        kind: NodeKind::Vless(VlessConfig {
            host: "".into(),
            port: 0,
            uuid_ref: "".into(),
            transport: VlessTransport::Tcp,
            xhttp_mode: XhttpMode::PacketUp,
            path: None,
            host_header: None,
            download_url: None,
            tls: true,
            sni: "bad host".into(),
            fingerprint: TlsFingerprintPreset::Chrome,
            sni_push_out: false,
            reality_public_key_b64: Some("short".into()),
            reality_short_id_hex: Some("zzzz".into()),
            flow: None,
            desync_mode: TcpDesyncMode::Auto,
            xmux_max_connections: 0,
            xmux_max_requests: 0,
            allow_ipv6: false,
            udp_enabled: false,
        }),
    });
    bad.nodes.push(NodeConfig {
        id: "hy2_bad".into(),
        name: "HY2".into(),
        enabled: true,
        priority: 11,
        kind: NodeKind::Hysteria2(Hysteria2Config {
            host: "".into(),
            port: 0,
            port_hopping: Some("99999-10".into()),
            password_ref: "".into(),
            salamander_password_ref: None,
            sni: "bad host".into(),
            pin_sha256_hex: Some("bad".into()),
            insecure: false,
            up_mbps: 0,
            down_mbps: 0,
            allow_ipv6: false,
            udp_enabled: false,
        }),
    });
    bad.dns = DnsConfig::DoH {
        url: "http://plain.example/dns-query".into(),
        bootstrap_ips: Vec::new(),
        fallback_mode: DnsFallbackMode::Strict,
        backup_doh: Vec::new(),
        allow_plain_udp_fallback: false,
    };
    let report = validate_profile(&bad, "org.bootfi.android");
    assert!(!report.valid);
    assert!(report.errors.len() >= 15);
}
