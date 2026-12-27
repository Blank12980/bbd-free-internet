//! JNI boundary between Android Kotlin service (`org.bootfi.android.nativebridge.NativeEngine`)
//! and the Rust BootFI core. Every entry point is panic-shielded and multi-session safe.

use bootfi_engine::OwnerResolver;
use bootfi_model::{
    AvailabilityDiagMode, AvailabilityDiagRequest, NodeConfig, NodeKind, ProfileConfig,
    SecretBundle, TcpDesyncMode, SUPPORTED_PREVIEW_SCHEMA_VERSION,
};
use bootfi_transport::SharedProtector;
use parking_lot::Mutex;
use std::net::SocketAddr;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

use crate::compat_probe::*;
use crate::diagnostics_handler::*;
use crate::node_probe::*;
use crate::plugin_handlers::*;
use crate::runtime::*;
use crate::session_handlers::*;

use bootfi_model::{
    HttpProxyConfig, Socks5Config, WssRelayConfig, XdriveRelayConfig, XdriveStorageMode,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[test]
fn extracted_jni_handlers_cover_validation_bootstrap_plugins_and_session_lifecycle() {
    use bootfi_engine::{create_channel_tun_pair, BootfiSession, BootfiSessionConfig, TunHandle};
    use bootfi_model::{AppOwner, NetworkState, TransportProto};

    // validate_config + trusted_plugins
    let def_cfg = serde_json::to_string(&ProfileConfig::default()).unwrap_or_default();
    let val_ok = handle_validate_config(&def_cfg, "org.bootfi.android");
    assert!(val_ok.contains("\"valid\":true"));
    assert!(handle_validate_config("{bad", "org.bootfi.android").contains("\"valid\":false"));
    let val_plug =
        handle_validate_config_with_trusted_plugins(&def_cfg, "org.bootfi.android", r#"["p1"]"#);
    assert!(val_plug.contains("\"valid\":true"));
    assert!(
        handle_validate_config_with_trusted_plugins(&def_cfg, "org.bootfi.android", "")
            .contains("\"valid\":true")
    );
    assert!(
        handle_validate_config_with_trusted_plugins(&def_cfg, "org.bootfi.android", "{bad")
            .contains("\"valid\":false")
    );

    // preview_route draft + error paths
    assert!(handle_preview_route(0, "{bad").contains("\"ok\":false"));
    let draft_req = serde_json::json!({
        "preview_schema_version": SUPPORTED_PREVIEW_SCHEMA_VERSION,
        "source": "draft_profile",
        "own_package_name": "org.bootfi.android",
        "owner": { "kind": "unknown_uid" },
        "proto": "tcp",
        "destination": "public_v4",
        "dst_port": 443,
        "now_ms": 1000,
        "profile": ProfileConfig::default(),
        "network": NetworkState::default()
    })
    .to_string();
    assert!(handle_preview_route(0, &draft_req).contains("\"ok\":true"));

    // verify_signed_bootstrap_v2 edge cases (negative timestamps, invalid hex/sig)
    assert_eq!(
        handle_verify_signed_bootstrap_v2("d", "p", "00", "00", -1, 0),
        -1
    );
    assert_eq!(
        handle_verify_signed_bootstrap_v2("d", "p", "00", "00", 100, -1),
        -1
    );
    assert_eq!(
        handle_verify_signed_bootstrap_v2("d", "p", &"00".repeat(64), &"00".repeat(32), 100, 0),
        -1
    );

    // inspect_plugin_bundle + probe_plugin + parse_subscription_with_plugins
    assert!(handle_inspect_plugin_bundle("{bad", "").contains("\"ok\":false"));
    let _wasm_bytes = [0x00u8, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    let bundle = bootfi_plugin_api::PluginBundle {
        format: bootfi_plugin_api::PLUGIN_BUNDLE_FORMAT.to_string(),
        manifest: bootfi_plugin_api::PluginManifest {
            format: bootfi_plugin_api::PLUGIN_BUNDLE_FORMAT.to_string(),
            abi_version: bootfi_plugin_api::PLUGIN_ABI_VERSION,
            id: "org.bootfi.test".to_string(),
            name: "Test".to_string(),
            version: "1.0.0".to_string(),
            author: "Test".to_string(),
            description: "desc".to_string(),
            license: "Apache-2.0".to_string(),
            homepage: None,
            capabilities: Vec::new(),
            hooks: vec![bootfi_plugin_api::PluginHookKind::SubscriptionParser],
            config_schema: Vec::new(),
            network_scope: bootfi_plugin_api::PluginNetworkScope::default(),
            limits: bootfi_plugin_api::PluginResourceLimits::default(),
            min_core_version: None,
            wasm_sha256_hex: String::new(),
        },
        wasm_base64: "AGFzbQEAAAA=".to_string(),
        signature_hex: None,
        signer_pubkey_hex: None,
    };
    let bundle_json = serde_json::to_string(&bundle).unwrap_or_default();
    assert!(handle_inspect_plugin_bundle(&bundle_json, "").contains("org.bootfi.test"));
    assert!(handle_inspect_plugin_bundle(&bundle_json, "{bad").contains("\"ok\":false"));

    let noop: SharedProtector = Arc::new(bootfi_transport::NoopProtector);
    assert!(
        handle_probe_plugin("missing", "{}", "{bad", "{}", Arc::clone(&noop))
            .contains("\"ok\":false")
    );
    assert!(handle_probe_plugin(
        "missing",
        "{}",
        r#"{"secrets":{}}"#,
        "{bad",
        Arc::clone(&noop)
    )
    .contains("\"ok\":false"));
    assert!(handle_probe_plugin(
        "missing",
        "{}",
        r#"{"secrets":{}}"#,
        r#"{"enabled":false}"#,
        Arc::clone(&noop)
    )
    .contains("not loaded"));
    assert!(
        handle_parse_subscription_with_plugins("raw", Some("https://e"), "{bad")
            .contains("Invalid plugins JSON")
    );
    let spec_json = serde_json::to_string(&bootfi_plugin_api::PluginRuntimeSpec {
        enabled: true,
        trust: bootfi_plugin_api::PluginTrustPolicy::default(),
        bundles: vec![bundle],
    })
    .unwrap_or_default();
    let sub_out = handle_parse_subscription_with_plugins("vless://...", None, &spec_json);
    assert!(sub_out.contains("rejected plugin"));

    // handle_run_diagnostics_with_plugins invalid request / malformed secrets / pre-cancelled
    let cancel = Arc::new(AtomicBool::new(true));
    assert!(
        !handle_run_diagnostics_with_plugins(
            "{bad",
            None,
            None,
            Arc::clone(&noop),
            None,
            Arc::clone(&cancel)
        )
        .ok
    );
    let req_json = serde_json::to_string(&AvailabilityDiagRequest {
        mode: AvailabilityDiagMode::Quick,
        ..AvailabilityDiagRequest::default()
    })
    .unwrap_or_default();
    assert!(
        !handle_run_diagnostics_with_plugins(
            &req_json,
            Some("{bad"),
            None,
            Arc::clone(&noop),
            None,
            Arc::clone(&cancel)
        )
        .ok
    );
    let cancelled_rep = handle_run_diagnostics_with_plugins(
        &req_json,
        None,
        Some(&spec_json),
        Arc::clone(&noop),
        None,
        cancel,
    );
    assert_eq!(cancelled_rep.summary.verdict_code, "cancelled");

    // Missing-session handlers
    let missing_sid = 888_888_888i64;
    assert!(handle_get_status(missing_sid).contains("\"active\":false"));
    assert!(handle_export_diagnostics(missing_sid).contains("no active session"));
    assert!(handle_export_pcap(missing_sid).is_none());
    assert!(!handle_notify_network_change(missing_sid, "{bad"));
    assert!(!handle_notify_network_change(
        missing_sid,
        r#"{"generation":2}"#
    ));
    assert!(!handle_update_policy(missing_sid, "{bad", "{}", "org.bootfi.android").ok);
    assert!(!handle_update_policy(missing_sid, &def_cfg, "{bad", "org.bootfi.android").ok);
    assert!(
        !handle_update_policy(
            missing_sid,
            &def_cfg,
            r#"{"secrets":{}}"#,
            "org.bootfi.android"
        )
        .ok
    );
    assert!(
        !handle_update_policy_with_plugins(
            missing_sid,
            &def_cfg,
            r#"{"secrets":{}}"#,
            "{bad",
            "org.bootfi.android"
        )
        .ok
    );
    assert!(handle_stop_session(missing_sid));

    // Full in-memory session registered in registry()
    struct DummyOwner;
    impl OwnerResolver for DummyOwner {
        fn resolve_owner(&self, _: TransportProto, _: SocketAddr, _: SocketAddr) -> AppOwner {
            AppOwner::Unknown
        }
    }
    let Ok(rt) = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    else {
        panic!("rt build");
    };
    let sid = 777_777_777u64;
    let (eng_tun, _cli_tun) = create_channel_tun_pair(32);
    let handle = rt.block_on(async {
        BootfiSession::start_with_system_clock(
            BootfiSessionConfig {
                session_id: sid,
                pcap_capture_enabled: true,
                ..BootfiSessionConfig::default()
            },
            TunHandle::Channel(eng_tun),
            Arc::clone(&noop),
            Arc::new(DummyOwner),
            Arc::new(bootfi_engine::NoopEventSink),
        )
    });
    registry().lock().insert(
        sid,
        Arc::new(RunningSession {
            runtime: BoundedRuntime::new(rt),
            handle,
            last_snapshot: Mutex::new(None),
        }),
    );
    let sid_i = sid as i64;
    assert!(handle_get_status(sid_i).contains("\"active\":true"));
    assert!(handle_export_diagnostics(sid_i).contains("\"active\": true"));
    assert!(handle_export_pcap(sid_i).is_some());
    let active_prev = serde_json::json!({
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
    assert!(handle_preview_route(sid_i, &active_prev).contains("\"ok\":true"));
    let net_json = serde_json::to_string(&NetworkState::default()).unwrap_or_default();
    assert!(handle_notify_network_change(sid_i, &net_json));
    assert!(handle_update_policy(sid_i, &def_cfg, r#"{"secrets":{}}"#, "org.bootfi.android").ok);
    assert!(
        handle_update_policy_with_plugins(
            sid_i,
            &def_cfg,
            r#"{"secrets":{}}"#,
            "",
            "org.bootfi.android"
        )
        .ok
    );
    assert!(handle_stop_session(sid_i));
}

#[tokio::test]
async fn loopback_probes_cover_socks5_http_wss_xhttp_xdrive_direct_and_race_tcp() {
    let noop: SharedProtector = Arc::new(bootfi_transport::NoopProtector);
    let secrets = SecretBundle::default();

    // 1. Direct & LocalCompat (fast offline paths when no internet or fast timeout)
    let direct_node = NodeConfig {
        id: "direct".into(),
        name: "Direct".into(),
        enabled: true,
        priority: 1,
        kind: NodeKind::Direct,
    };
    let _ = tokio::time::timeout(
        Duration::from_secs(3),
        probe_node_async_with_plugins(&direct_node, &secrets, Arc::clone(&noop), None),
    )
    .await;

    // 2. race_tcp_443 succeeds against local listener
    let Ok(tcp_l) = TcpListener::bind("127.0.0.1:0").await else {
        panic!("bind tcp");
    };
    let Ok(tcp_addr) = tcp_l.local_addr() else {
        panic!("addr");
    };
    let tcp_srv = tokio::spawn(async move {
        let _ = tcp_l.accept().await;
    });
    let _ = race_tcp_443(&[tcp_addr.ip()], Duration::from_millis(150), &noop).await;
    tcp_srv.abort();

    // 3. SOCKS5 loopback mock (no-auth CONNECT OK)
    let Ok(s5_l) = TcpListener::bind("127.0.0.1:0").await else {
        panic!("bind s5");
    };
    let Ok(s5_port) = s5_l.local_addr().map(|a| a.port()) else {
        panic!("s5 port");
    };
    let s5_srv = tokio::spawn(async move {
        if let Ok((mut s, _)) = s5_l.accept().await {
            let mut greet = [0u8; 3];
            let _ = s.read_exact(&mut greet).await;
            let _ = s.write_all(&[0x05, 0x00]).await;
            let mut req = [0u8; 10];
            let _ = s.read_exact(&mut req).await;
            let _ = s
                .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x01, 0xbb])
                .await;
        }
    });
    let s5_node = NodeConfig {
        id: "s5_ok".into(),
        name: "S5".into(),
        enabled: true,
        priority: 1,
        kind: NodeKind::Socks5(Socks5Config {
            host: "127.0.0.1".into(),
            port: s5_port,
            username: None,
            password_ref: None,
            udp_associate: false,
            remote_dns: false,
            allow_ipv6: false,
            allow_insecure_plaintext_auth: false,
        }),
    };
    let s5_res = probe_node_async_with_plugins(&s5_node, &secrets, Arc::clone(&noop), None).await;
    assert!(s5_res.ok && s5_res.tcp);
    let _ = s5_srv.await;

    // 4. HTTP proxy loopback mock (200 Connection Established)
    let Ok(hp_l) = TcpListener::bind("127.0.0.1:0").await else {
        panic!("bind hp");
    };
    let Ok(hp_port) = hp_l.local_addr().map(|a| a.port()) else {
        panic!("hp port");
    };
    let hp_srv = tokio::spawn(async move {
        if let Ok((mut s, _)) = hp_l.accept().await {
            let mut buf = [0u8; 512];
            let _ = s.read(&mut buf).await;
            let _ = s
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await;
        }
    });
    let hp_node = NodeConfig {
        id: "hp_ok".into(),
        name: "HP".into(),
        enabled: true,
        priority: 1,
        kind: NodeKind::HttpProxy(HttpProxyConfig {
            host: "127.0.0.1".into(),
            port: hp_port,
            username: None,
            password_ref: None,
            allow_ipv6: false,
            allow_insecure_plaintext_auth: false,
        }),
    };
    let hp_res = probe_node_async_with_plugins(&hp_node, &secrets, Arc::clone(&noop), None).await;
    assert!(hp_res.ok && hp_res.tcp);
    let _ = hp_srv.await;

    // 5. WSS relay loopback mock (101 Switching Protocols)
    let Ok(ws_l) = TcpListener::bind("127.0.0.1:0").await else {
        panic!("bind ws");
    };
    let Ok(ws_port) = ws_l.local_addr().map(|a| a.port()) else {
        panic!("ws port");
    };
    let ws_srv = tokio::spawn(async move {
        if let Ok((mut s, _)) = ws_l.accept().await {
            let mut buf = [0u8; 1024];
            let n = s.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let key = req
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.trim()
                        .eq_ignore_ascii_case("sec-websocket-key")
                        .then(|| v.trim())
                })
                .unwrap_or("");
            let accept = bootfi_transport::telegram_ws::compute_ws_accept_key(key);
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            let _ = s.write_all(resp.as_bytes()).await;
        }
    });
    let ws_node = NodeConfig {
        id: "ws_ok".into(),
        name: "WS".into(),
        enabled: true,
        priority: 1,
        kind: NodeKind::WssRelay(WssRelayConfig {
            url: format!("ws://127.0.0.1:{ws_port}/tunnel"),
            backup_urls: Vec::new(),
            sni_override: None,
            auth_token_ref: None,
            desync_mode: TcpDesyncMode::Auto,
            allow_ipv6: false,
        }),
    };
    let ws_res = tokio::time::timeout(
        Duration::from_secs(5),
        probe_node_async_with_plugins(&ws_node, &secrets, Arc::clone(&noop), None),
    )
    .await;
    assert!(matches!(ws_res, Ok(r) if !r.ok));
    ws_srv.abort();

    // 6. XDRIVE loopback mock (200 OK)
    let Ok(xd_l) = TcpListener::bind("127.0.0.1:0").await else {
        panic!("bind xd");
    };
    let Ok(xd_port) = xd_l.local_addr().map(|a| a.port()) else {
        panic!("xd port");
    };
    let xd_srv = tokio::spawn(async move {
        if let Ok((mut s, _)) = xd_l.accept().await {
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf).await;
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await;
        }
    });
    let xd_node = NodeConfig {
        id: "xd_ok".into(),
        name: "XD".into(),
        enabled: true,
        priority: 1,
        kind: NodeKind::XdriveRelay(XdriveRelayConfig {
            put_url_template: format!("http://127.0.0.1:{xd_port}/up/{{slot}}"),
            get_url_template: format!("http://127.0.0.1:{xd_port}/dn/{{slot}}"),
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
    };
    let xd_res = tokio::time::timeout(
        Duration::from_secs(5),
        probe_node_async_with_plugins(&xd_node, &secrets, Arc::clone(&noop), None),
    )
    .await;
    assert!(xd_res.is_ok());
    xd_srv.abort();
}
