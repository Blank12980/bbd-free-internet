use super::sample_wg_node;
use bootfi_model::*;

#[test]
fn bug_wave1_model_hardening_regression_tests() -> Result<(), Box<dyn std::error::Error>> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    // BUG-036: 198.18.0.0/15, 240.0.0.0/4, ::/96 IPv4-compat, ::ffff:0:0:0/96, 6to4, fec0::/10.
    assert!(is_private_or_lan_ip(IpAddr::V4(Ipv4Addr::new(
        198, 18, 0, 1
    ))));
    assert!(is_private_or_lan_ip(IpAddr::V4(Ipv4Addr::new(
        198, 19, 255, 254
    ))));
    assert!(!is_private_or_lan_ip(IpAddr::V4(Ipv4Addr::new(
        198, 20, 0, 1
    ))));
    assert!(is_private_or_lan_ip(IpAddr::V4(Ipv4Addr::new(
        240, 0, 0, 1
    ))));
    assert!(is_private_or_lan_ip(IpAddr::V6("::127.0.0.1".parse()?)));
    assert!(is_private_or_lan_ip(IpAddr::V6(
        "::ffff:0:127.0.0.1".parse()?
    )));
    assert!(is_private_or_lan_ip(IpAddr::V6(
        "2002:7f00:0001::1".parse()?
    )));
    assert!(is_private_or_lan_ip(IpAddr::V6(
        "2002:c0a8:0101::1".parse()?
    )));
    assert!(!is_private_or_lan_ip(IpAddr::V6(
        "2002:0808:0808::1".parse()?
    )));
    assert!(is_private_or_lan_ip(IpAddr::V6(Ipv6Addr::new(
        0xfec0, 0, 0, 0, 0, 0, 0, 1
    ))));

    // BUG-034: is_protected_tunnel rejects insecure hy2 without pin, masque WARP, whitespace REALITY key.
    let hy2_insec = NodeKind::Hysteria2(Hysteria2Config {
        host: "203.0.113.2".into(),
        port: 443,
        port_hopping: None,
        password_ref: "pw".into(),
        salamander_password_ref: None,
        sni: "h.example.com".into(),
        pin_sha256_hex: None,
        insecure: true,
        up_mbps: 0,
        down_mbps: 0,
        allow_ipv6: false,
        udp_enabled: true,
    });
    assert!(!hy2_insec.is_protected_tunnel());

    let warp_masque = NodeKind::Warp(WarpConfig {
        mode: WarpMode::MasqueH3,
        endpoint_host: "162.159.192.1".into(),
        endpoint_port: 443,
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
    });
    assert!(!warp_masque.is_protected_tunnel());

    let vless_ws_key = NodeKind::Vless(VlessConfig {
        host: "203.0.113.3".into(),
        port: 443,
        uuid_ref: "u".into(),
        transport: VlessTransport::Tcp,
        xhttp_mode: XhttpMode::PacketUp,
        path: None,
        host_header: None,
        download_url: None,
        tls: false,
        sni: String::new(),
        fingerprint: TlsFingerprintPreset::Default,
        sni_push_out: false,
        reality_public_key_b64: Some("   ".into()),
        reality_short_id_hex: None,
        flow: None,
        desync_mode: TcpDesyncMode::Auto,
        xmux_max_connections: 2,
        xmux_max_requests: 600,
        allow_ipv6: false,
        udp_enabled: true,
    });
    assert!(!vless_ws_key.is_protected_tunnel());

    // BUG-071: HttpsProxyConfig.allow_classical_curves_fallback defaults to true.
    let hp: HttpsProxyConfig = serde_json::from_str(
        r#"{"host":"p.example.com","port":443,"sni_override":null,"username":null,"password_ref":null,"allow_ipv6":false}"#,
    )?;
    assert!(hp.allow_classical_curves_fallback);

    // BUG-050 / BUG-053 / BUG-057: validate rejects disabled MandatoryTunnel, CRLF DoH, private TURN peer, bad S3, bad AWG s3.
    let mut prof = ProfileConfig::default();
    let mut wg_disabled = sample_wg_node("wg_off");
    wg_disabled.enabled = false;
    prof.nodes.push(wg_disabled);
    prof.app_rules.insert(
        "com.sec.app".into(),
        AppRule {
            kind: AppRuleKind::MandatoryTunnel,
            quality: QualityProfile::Default,
            allow_direct: false,
            allowed_nodes: vec!["wg_off".into()],
            dns_override: Some(DnsConfig::DoH {
                url: "https://dns.example.com/dns-query\r\nX: 1".into(),
                bootstrap_ips: vec![],
                fallback_mode: DnsFallbackMode::Balanced,
                backup_doh: vec![],
                allow_plain_udp_fallback: false,
            }),
        },
    );
    prof.nodes.push(NodeConfig {
        id: "turn_priv".into(),
        name: "TURN priv".into(),
        enabled: true,
        priority: 40,
        kind: NodeKind::TurnRelay(TurnRelayConfig {
            host: "turn.example.com".into(),
            port: 3478,
            transport: TurnTransport::Tls,
            sni: "turn.example.com".into(),
            username: "u".into(),
            password_ref: "pw".into(),
            peer_addr: "127.0.0.1:51820".into(),
            allow_ipv6: false,
        }),
    });
    let rep = validate_profile(&prof, "org.bootfi.android");
    assert!(!rep.valid);
    assert!(rep
        .errors
        .iter()
        .any(|e| e.code == ValidationCode::NoTunnelForStrictRule));
    assert!(rep
        .errors
        .iter()
        .any(|e| e.path.ends_with(".dns_override.url")));
    assert!(rep.errors.iter().any(|e| e.path.ends_with(".peer_addr")));
    Ok(())
}

#[test]
fn iter2_rejects_control_chars_and_non_canonical_ipv4_literals() {
    let mut prof = ProfileConfig::default();
    prof.nodes.push(NodeConfig {
        id: "turn_octal".into(),
        name: "TURN octal".into(),
        enabled: true,
        priority: 40,
        kind: NodeKind::TurnRelay(TurnRelayConfig {
            host: "turn.example.com".into(),
            port: 3478,
            transport: TurnTransport::Udp,
            sni: "turn.example.com".into(),
            username: "u\r\nbad".into(),
            password_ref: "pw".into(),
            peer_addr: "0177.0.0.1:51820".into(),
            allow_ipv6: false,
        }),
    });
    prof.nodes.push(NodeConfig {
        id: "socks_ctl".into(),
        name: "SOCKS ctl".into(),
        enabled: true,
        priority: 50,
        kind: NodeKind::Socks5(Socks5Config {
            host: "proxy.example.com\n".into(),
            port: 1080,
            username: Some("u".into()),
            password_ref: None,
            udp_associate: true,
            remote_dns: true,
            allow_ipv6: false,
            allow_insecure_plaintext_auth: false,
        }),
    });
    prof.nodes.push(NodeConfig {
        id: "wss_at".into(),
        name: "WSS userinfo".into(),
        enabled: true,
        priority: 60,
        kind: NodeKind::WssRelay(WssRelayConfig {
            url: "wss://user@relay.example.com/tunnel".into(),
            backup_urls: vec![],
            sni_override: None,
            auth_token_ref: None,
            desync_mode: TcpDesyncMode::Auto,
            allow_ipv6: false,
        }),
    });
    prof.app_rules.insert(
        "com.bad.doh".into(),
        AppRule {
            kind: AppRuleKind::Auto,
            quality: QualityProfile::Default,
            allow_direct: true,
            allowed_nodes: vec![],
            dns_override: Some(DnsConfig::DoH {
                url: "http://dns.example.com/dns-query".into(),
                bootstrap_ips: vec![],
                fallback_mode: DnsFallbackMode::Balanced,
                backup_doh: vec![],
                allow_plain_udp_fallback: false,
            }),
        },
    );

    let rep = validate_profile(&prof, "org.bootfi.android");
    assert!(!rep.valid);
    assert!(rep.errors.iter().any(|e| e.path.ends_with(".peer_addr")));
    assert!(rep
        .errors
        .iter()
        .any(|e| e.path.contains("turn_octal") || e.path.ends_with(".username")));
    assert!(rep.errors.iter().any(|e| e.path.ends_with(".host")));
    assert!(rep.errors.iter().any(|e| e.path.ends_with(".url")));
    assert!(rep
        .errors
        .iter()
        .any(|e| e.path.ends_with(".dns_override.url")));
}

#[test]
fn iter3_awg_cps_and_relay_sni_override_validation() {
    let mut prof = ProfileConfig::default();
    let mut wg = sample_wg_node("awg_cps_ok");
    if let NodeKind::WireGuard(ref mut inner) = wg.kind {
        inner.obfuscation = Some(AmneziaWgConfig {
            jc: 2,
            jmin: 10,
            jmax: 20,
            s1: 4,
            s2: 8,
            s3: 0,
            s4: 0,
            h1: 1000,
            h1_max: None,
            h2: 2000,
            h2_max: None,
            h3: 3000,
            h3_max: None,
            h4: 4000,
            h4_max: None,
            i1: Some("<c> <b deadbeef> <r 1392>".into()),
            i2: None,
            i3: None,
            i4: None,
            i5: None,
        });
    }
    prof.nodes.push(wg);
    assert!(validate_profile(&prof, "org.bootfi.android").valid);

    let mut bad = ProfileConfig::default();
    let mut bad_wg = sample_wg_node("awg_cps_bad");
    if let NodeKind::WireGuard(ref mut inner) = bad_wg.kind {
        inner.obfuscation = Some(AmneziaWgConfig {
            jc: 2,
            jmin: 10,
            jmax: 20,
            s1: 4,
            s2: 8,
            s3: 0,
            s4: 0,
            h1: 1000,
            h1_max: None,
            h2: 2000,
            h2_max: None,
            h3: 3000,
            h3_max: None,
            h4: 4000,
            h4_max: None,
            i1: Some("<r 1401>".into()),
            i2: None,
            i3: None,
            i4: None,
            i5: None,
        });
    }
    bad.nodes.push(bad_wg);
    bad.nodes.push(NodeConfig {
        id: "xd_bad_sni".into(),
        name: "XD bad sni".into(),
        enabled: true,
        priority: 20,
        kind: NodeKind::XdriveRelay(XdriveRelayConfig {
            put_url_template: "https://store.example.com/up/{slot}".into(),
            get_url_template: "https://store.example.com/dn/{slot}".into(),
            delete_url_template: None,
            sni_override: Some("bad.example\r\nX-Inject: 1".into()),
            auth_token_ref: None,
            desync_mode: TcpDesyncMode::Auto,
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
    bad.nodes.push(NodeConfig {
        id: "wasm_bad_sni".into(),
        name: "WASM bad sni".into(),
        enabled: true,
        priority: 30,
        kind: NodeKind::WasmTransport(WasmTransportConfig {
            upstream_url: "wss://water.example.com/ws".into(),
            module_base64: "AGFzbQEAAAA=".into(),
            signature_hex: "aa".repeat(64),
            trusted_signer_pubkeys_hex: vec!["bb".repeat(32)],
            abi_mode: WasmAbiMode::ByteFilter,
            sni_override: Some("bad host.example".into()),
            auth_token_ref: None,
            desync_mode: TcpDesyncMode::Auto,
            allow_ipv6: false,
            max_memory_bytes: DEFAULT_WASM_MAX_MEMORY_BYTES,
            fuel_per_call: DEFAULT_WASM_FUEL_PER_CALL,
        }),
    });
    let rep = validate_profile(&bad, "org.bootfi.android");
    assert!(!rep.valid);
    assert!(rep
        .errors
        .iter()
        .any(|e| e.path.contains("awg_cps_bad") || e.path.ends_with(".i1")));
    assert!(rep.errors.iter().any(|e| e.path.ends_with(".sni_override")));
    assert!(
        rep.errors
            .iter()
            .filter(|e| e.path.ends_with(".sni_override"))
            .count()
            >= 2
    );
}
