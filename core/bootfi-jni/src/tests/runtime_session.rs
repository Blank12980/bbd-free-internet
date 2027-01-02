//! JNI boundary between Android Kotlin service (`org.bootfi.android.nativebridge.NativeEngine`)
//! and the Rust BootFI core. Every entry point is panic-shielded and multi-session safe.

use bootfi_model::{
    AvailabilityDiagMode, FailureClass, NodeConfig, NodeKind, SecretBundle, TcpDesyncMode,
};
use bootfi_transport::SharedProtector;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

use crate::compat_probe::*;
use crate::diagnostics_handler::*;
use crate::node_probe::*;
use crate::plugin_handlers::*;
use crate::runtime::*;

use bootfi_model::{
    AnyTlsConfig, DnsTunnelConfig, DnsTunnelProtocol, DnsTunnelRecordType, DnsTunnelTransport,
    HttpProxyConfig, HttpsProxyConfig, Hysteria2Config, PluginNodeConfig, ProxyPoolConfig,
    ProxyPoolKind, Socks5Config, TlsFingerprintPreset, TrustTunnelConfig, TrustTunnelProtocol,
    TurnRelayConfig, TurnTransport, VlessConfig, VlessTransport, WasmAbiMode, WasmTransportConfig,
    WebRtcSfuConfig, WebRtcSfuMode, WireGuardConfig, WssRelayConfig, XdriveRelayConfig,
    XdriveStorageMode, XhttpRelayConfig,
};
use bootfi_plugin_host::PluginNetBridge;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[test]
fn pure_runtime_cancel_registry_and_error_helpers() {
    let _ = registry();
    assert!(lookup_session(999_999_999).is_err());

    let flag1 = Arc::new(AtomicBool::new(false));
    let flag2 = Arc::new(AtomicBool::new(false));
    let run1 = register_diag_run(Arc::clone(&flag1));
    assert!(active_diag_run_slot().lock().is_some());
    // Clearing a different run_id must not clear the active run.
    clear_diag_run_if_same(run1 + 999);
    assert!(active_diag_run_slot().lock().is_some());
    {
        let _guard = DiagCancelGuard(run1);
        // Simulate cancel arriving for run1 before run1 finishes.
        if let Some((_, active)) = active_diag_run_slot().lock().as_ref() {
            active.store(true, std::sync::atomic::Ordering::Release);
        }
        assert!(flag1.load(std::sync::atomic::Ordering::Acquire));
    }
    assert!(active_diag_run_slot().lock().is_none());
    // Starting run2 immediately after run1 was canceled must NOT inherit run1's cancel flag.
    let run2 = register_diag_run(Arc::clone(&flag2));
    assert_ne!(run1, run2);
    assert!(!flag2.load(std::sync::atomic::Ordering::Acquire));
    clear_diag_run_if_same(run2);
    assert!(active_diag_run_slot().lock().is_none());

    let err_rep = diag_error_report(AvailabilityDiagMode::Quick, "boom");
    assert!(!err_rep.ok);
    assert_eq!(err_rep.error.as_deref(), Some("boom"));
    assert_eq!(err_rep.summary.verdict_code, "error");

    let probe_err = ProbeNodeResponse::err(true, Some(FailureClass::Network), "timed out");
    assert!(!probe_err.ok);
    assert!(probe_err.encrypted);
    assert_eq!(probe_err.error.as_deref(), Some("timed out"));

    let deny = DenyAllPluginNetBridge;
    assert!(deny.protect_fd(1).is_err());
    assert!(deny
        .resolve_public_addrs("example.org", 443, false, Duration::from_secs(1))
        .is_err());

    // BoundedRuntime outside tokio runtime
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => panic!("build rt: {e}"),
    };
    let mut brt = BoundedRuntime::new(rt);
    assert_eq!(brt.block_on(async { 42 }), 42);
    brt.shutdown_timeout(Duration::from_millis(50));

    // load_plugin_registry_from_json error and disabled spec
    let noop: SharedProtector = Arc::new(bootfi_transport::NoopProtector);
    assert!(load_plugin_registry_from_json("{bad", Arc::clone(&noop)).is_err());
    let disabled = match load_plugin_registry_from_json(r#"{"enabled":false}"#, noop) {
        Ok(v) => v,
        Err(e) => panic!("disabled spec failed: {e}"),
    };
    assert!(disabled.0.is_empty());
    assert!(disabled.2.is_empty());
}

#[tokio::test]
async fn resolve_race_and_probe_node_paths_work_offline_and_loopback() {
    let noop: SharedProtector = Arc::new(bootfi_transport::NoopProtector);

    // BoundedRuntime dropped inside tokio runtime uses shutdown_background safely
    let inner_rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => panic!("build inner rt: {e}"),
    };
    let mut brt = BoundedRuntime::new(inner_rt);
    brt.shutdown_timeout(Duration::from_millis(50));

    // resolve_probe_addr literal IPv4/IPv6
    assert_eq!(
        resolve_probe_addr("127.0.0.1", 443, false, noop.as_ref()).await,
        Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443))
    );
    assert!(resolve_probe_addr("::1", 443, false, noop.as_ref())
        .await
        .is_err());
    assert!(resolve_probe_addr("::1", 443, true, noop.as_ref())
        .await
        .is_ok());

    // race_tcp_443 empty
    assert_eq!(
        race_tcp_443(&[], Duration::from_millis(50), &noop).await,
        None
    );

    // Loopback HTTP proxy returning 407 Proxy Authentication Required
    let http_listener = match TcpListener::bind("127.0.0.1:0").await {
        Ok(l) => l,
        Err(e) => panic!("bind http mock: {e}"),
    };
    let http_port = match http_listener.local_addr() {
        Ok(a) => a.port(),
        Err(e) => panic!("local_addr: {e}"),
    };
    let http_task = tokio::spawn(async move {
        if let Ok((mut sock, _)) = http_listener.accept().await {
            let mut buf = [0u8; 512];
            let _ = sock.read(&mut buf).await;
            let _ = sock
                .write_all(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n",
                )
                .await;
        }
    });

    let secrets = SecretBundle::default();
    let http_node = NodeConfig {
        id: "hp1".into(),
        name: "HTTP".into(),
        enabled: true,
        priority: 1,
        kind: NodeKind::HttpProxy(HttpProxyConfig {
            host: "127.0.0.1".into(),
            port: http_port,
            username: None,
            password_ref: None,
            allow_ipv6: false,
            allow_insecure_plaintext_auth: false,
        }),
    };
    let hp_res = probe_node_async_with_plugins(&http_node, &secrets, Arc::clone(&noop), None).await;
    assert!(!hp_res.ok);
    let _ = http_task.await;

    // Refused port & missing-secret fast failure paths across node kinds
    let closed_port = {
        let l = match TcpListener::bind("127.0.0.1:0").await {
            Ok(l) => l,
            Err(e) => panic!("bind temp: {e}"),
        };
        match l.local_addr() {
            Ok(a) => a.port(),
            Err(e) => panic!("addr: {e}"),
        }
    };

    let test_nodes = vec![
        NodeConfig {
            id: "s5".into(),
            name: "S5".into(),
            enabled: true,
            priority: 1,
            kind: NodeKind::Socks5(Socks5Config {
                host: "127.0.0.1".into(),
                port: closed_port,
                username: None,
                password_ref: None,
                udp_associate: false,
                remote_dns: false,
                allow_ipv6: false,
                allow_insecure_plaintext_auth: false,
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
                sni_override: None,
                username: None,
                password_ref: None,
                allow_ipv6: false,
                allow_classical_curves_fallback: true,
                connect_udp: false,
            }),
        },
        NodeConfig {
            id: "wg".into(),
            name: "WG".into(),
            enabled: true,
            priority: 3,
            kind: NodeKind::WireGuard(WireGuardConfig {
                endpoint_host: "127.0.0.1".into(),
                endpoint_port: closed_port,
                local_ipv4: Some("10.0.0.2/32".into()),
                local_ipv6: None,
                peer_public_key_b64: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
                private_key_ref: "missing".into(),
                preshared_key_ref: None,
                allowed_ips: vec!["0.0.0.0/0".into()],
                keepalive_secs: None,
                mtu: 1280,
                obfuscation: None,
            }),
        },
        NodeConfig {
            id: "pl".into(),
            name: "PL".into(),
            enabled: true,
            priority: 4,
            kind: NodeKind::Plugin(PluginNodeConfig {
                plugin_id: "org.bootfi.missing".into(),
                config_json: String::new(),
                secret_refs: std::collections::BTreeMap::new(),
                supports_tcp: true,
                supports_udp: false,
                is_encrypted_tunnel: false,
                allow_ipv6: false,
                remote_dns: false,
                desync_mode: TcpDesyncMode::Auto,
            }),
        },
        NodeConfig {
            id: "tt".into(),
            name: "TT".into(),
            enabled: true,
            priority: 5,
            kind: NodeKind::TrustTunnel(TrustTunnelConfig {
                host: "127.0.0.1".into(),
                port: closed_port,
                sni: "127.0.0.1".into(),
                username: None,
                password_ref: None,
                protocol: TrustTunnelProtocol::Auto,
                allow_ipv6: false,
                udp_enabled: false,
            }),
        },
        NodeConfig {
            id: "at".into(),
            name: "AT".into(),
            enabled: true,
            priority: 6,
            kind: NodeKind::AnyTls(AnyTlsConfig {
                host: "127.0.0.1".into(),
                port: closed_port,
                sni: "127.0.0.1".into(),
                password_ref: "missing".into(),
                padding_scheme: None,
                idle_session_check_interval_secs: 30,
                idle_session_timeout_secs: 30,
                min_idle_session: 0,
                allow_ipv6: false,
                udp_enabled: false,
            }),
        },
        NodeConfig {
            id: "vl".into(),
            name: "VL".into(),
            enabled: true,
            priority: 7,
            kind: NodeKind::Vless(VlessConfig {
                host: "127.0.0.1".into(),
                port: closed_port,
                uuid_ref: "missing".into(),
                transport: VlessTransport::Tcp,
                xhttp_mode: bootfi_model::XhttpMode::PacketUp,
                path: None,
                host_header: None,
                download_url: None,
                tls: false,
                sni: "127.0.0.1".into(),
                fingerprint: TlsFingerprintPreset::Chrome,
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
            id: "hy2".into(),
            name: "HY2".into(),
            enabled: true,
            priority: 8,
            kind: NodeKind::Hysteria2(Hysteria2Config {
                host: "127.0.0.1".into(),
                port: closed_port,
                port_hopping: None,
                password_ref: "missing".into(),
                salamander_password_ref: None,
                sni: "127.0.0.1".into(),
                pin_sha256_hex: None,
                insecure: false,
                up_mbps: 10,
                down_mbps: 10,
                allow_ipv6: false,
                udp_enabled: false,
            }),
        },
        NodeConfig {
            id: "ws".into(),
            name: "WS".into(),
            enabled: true,
            priority: 9,
            kind: NodeKind::WssRelay(WssRelayConfig {
                url: format!("wss://127.0.0.1:{closed_port}/ws"),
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
            priority: 10,
            kind: NodeKind::XhttpRelay(XhttpRelayConfig {
                url: format!("https://127.0.0.1:{closed_port}/xh"),
                backup_urls: Vec::new(),
                download_url: None,
                sni_override: None,
                auth_token_ref: None,
                desync_mode: TcpDesyncMode::Auto,
                allow_ipv6: false,
                max_packet_up_bytes: 16384,
                xmux_max_connections: 1,
                xmux_max_requests: 100,
                http2: false,
                h2_header_fragmentation: false,
            }),
        },
        NodeConfig {
            id: "xd".into(),
            name: "XD".into(),
            enabled: true,
            priority: 11,
            kind: NodeKind::XdriveRelay(XdriveRelayConfig {
                put_url_template: format!("https://127.0.0.1:{closed_port}/u/{{slot}}"),
                get_url_template: format!("https://127.0.0.1:{closed_port}/d/{{slot}}"),
                delete_url_template: None,
                sni_override: None,
                auth_token_ref: None,
                desync_mode: TcpDesyncMode::Auto,
                allow_ipv6: false,
                slot_count: 4,
                max_chunk_bytes: 1024,
                poll_interval_ms: 200,
                storage_mode: XdriveStorageMode::RawTemplate,
                s3_region: None,
                s3_access_key_id: None,
                s3_secret_key_ref: None,
                server_pubkey_hex: None,
            }),
        },
        NodeConfig {
            id: "wt".into(),
            name: "WT".into(),
            enabled: true,
            priority: 12,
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
            id: "sfu".into(),
            name: "SFU".into(),
            enabled: true,
            priority: 13,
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
                password_ref: "missing".into(),
                peer_addr: "127.0.0.1:9".into(),
                allow_ipv6: false,
            }),
        },
        NodeConfig {
            id: "dnst".into(),
            name: "DNST".into(),
            enabled: true,
            priority: 15,
            kind: NodeKind::DnsTunnel(DnsTunnelConfig {
                domain: "t.example".into(),
                resolver: format!("127.0.0.1:{closed_port}"),
                transport: DnsTunnelTransport::Udp,
                server_pubkey_hex: "00".repeat(32),
                max_label_bytes: 32,
                max_qname_bytes: 200,
                poll_interval_ms: 200,
                desync_mode: TcpDesyncMode::Auto,
                allow_ipv6: false,
                resolvers: Vec::new(),
                record_type: DnsTunnelRecordType::Txt,
                protocol: DnsTunnelProtocol::BootfiArq,
            }),
        },
        NodeConfig {
            id: "pp".into(),
            name: "PP".into(),
            enabled: true,
            priority: 16,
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
    ];

    let reg = Arc::new(bootfi_plugin_host::PluginRegistry::new());
    for node in &test_nodes {
        let res = tokio::time::timeout(
            Duration::from_secs(6),
            probe_node_async_with_plugins(
                node,
                &secrets,
                Arc::clone(&noop),
                Some(Arc::clone(&reg)),
            ),
        )
        .await;
        match res {
            Ok(r) => assert!(!r.ok, "expected failure for {} on closed/missing", node.id),
            Err(_) => {
                assert!(node.id == "dnst" || node.id == "pp");
            }
        }
    }
}
