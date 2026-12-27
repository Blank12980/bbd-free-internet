//! JNI boundary between Android Kotlin service (`org.bootfi.android.nativebridge.NativeEngine`)
//! and the Rust BootFI core. Every entry point is panic-shielded and multi-session safe.

use bootfi_model::{
    FailureClass, LocalCompatProfile, NodeConfig, NodeKind, SecretBundle, TcpDesyncMode,
};
use bootfi_transport::{SharedProtector, SocketProtector, TlsClientProfile, WAVE1_STRATEGIES};
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use crate::compat_probe::*;
use crate::node_probe::*;

use bootfi_model::{HttpProxyConfig, PluginNodeConfig, Socks5Config};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[tokio::test]
async fn compat_probe_wave_auth_edges_and_reject_protector_cover_jni_prober() {
    struct RejectProtector;
    impl SocketProtector for RejectProtector {
        fn protect(&self, _fd: i32) -> io::Result<()> {
            Err(io::Error::new(io::ErrorKind::PermissionDenied, "rejected"))
        }
    }
    let reject: SharedProtector = Arc::new(RejectProtector);
    let noop: SharedProtector = Arc::new(bootfi_transport::NoopProtector);
    let secrets = SecretBundle::default();
    let tls = TlsClientProfile::default();
    let compat = LocalCompatProfile::default();

    let Ok(tmp_l) = TcpListener::bind("127.0.0.1:0").await else {
        panic!("bind");
    };
    let Ok(closed_port) = tmp_l.local_addr().map(|a| a.port()) else {
        panic!("port");
    };
    drop(tmp_l);
    let loop_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);

    // LocalCompat node IDs (video / messengers / discord / default) with RejectProtector (fast offline!).
    for id in [
        "local_video",
        "local_messengers",
        "local_discord",
        "local_default",
    ] {
        let node = NodeConfig {
            id: id.into(),
            name: id.into(),
            enabled: true,
            priority: 1,
            kind: NodeKind::LocalCompat(compat.clone()),
        };
        let res = tokio::time::timeout(
            Duration::from_secs(4),
            probe_node_async_with_plugins(&node, &secrets, Arc::clone(&reject), None),
        )
        .await;
        assert!(res.is_ok());
    }

    // Direct node with RejectProtector
    let direct = NodeConfig {
        id: "direct_rej".into(),
        name: "Direct".into(),
        enabled: true,
        priority: 1,
        kind: NodeKind::Direct,
    };
    let _ = tokio::time::timeout(
        Duration::from_secs(3),
        probe_node_async_with_plugins(&direct, &secrets, Arc::clone(&reject), None),
    )
    .await;

    // probe_compat_service_on_ip (Auto and explicit RawSplit) + run_compat_strategy_wave + query_doh_endpoints_concurrently
    assert!(probe_compat_service_on_ip(
        CompatServiceIpProbe {
            service: "YouTube",
            host: "www.youtube.com",
            ip: loop_ip,
            port: closed_port,
            check_body: true,
            effective_mode: TcpDesyncMode::Auto,
            used_gfe_fallback: false,
            used_wa_vip_fallback: false,
            compat: &compat,
        },
        &tls,
        &noop,
    )
    .await
    .is_err());

    assert!(probe_compat_service_on_ip(
        CompatServiceIpProbe {
            service: "Discord GW",
            host: "gateway.discord.gg",
            ip: loop_ip,
            port: closed_port,
            check_body: false,
            effective_mode: TcpDesyncMode::RawSplit,
            used_gfe_fallback: true,
            used_wa_vip_fallback: false,
            compat: &compat,
        },
        &tls,
        &noop,
    )
    .await
    .is_err());

    assert!(probe_compat_service_on_ip(
        CompatServiceIpProbe {
            service: "WhatsApp Media",
            host: "mmg.whatsapp.net",
            ip: loop_ip,
            port: closed_port,
            check_body: false,
            effective_mode: TcpDesyncMode::RawSplit,
            used_gfe_fallback: false,
            used_wa_vip_fallback: true,
            compat: &compat,
        },
        &tls,
        &reject,
    )
    .await
    .is_err());

    assert!(run_compat_strategy_wave(
        CompatWaveTarget {
            ip: loop_ip,
            port: closed_port,
            host: "www.youtube.com",
            compat: &compat,
            check_body: true,
        },
        &WAVE1_STRATEGIES[..2],
        &tls,
        &reject,
    )
    .await
    .is_err());

    let _ = query_doh_endpoints_concurrently(
        "example.com",
        &[([127, 0, 0, 1], "127.0.0.1")],
        &tls,
        Duration::from_millis(100),
        &reject,
    )
    .await;

    // Missing password secret paths on SOCKS5/HTTP/WireGuard/Plugin
    let s5_missing = NodeConfig {
        id: "s5m".into(),
        name: "S5M".into(),
        enabled: true,
        priority: 1,
        kind: NodeKind::Socks5(Socks5Config {
            host: "127.0.0.1".into(),
            port: closed_port,
            username: Some("u".into()),
            password_ref: Some("missing_pw".into()),
            udp_associate: true,
            remote_dns: true,
            allow_ipv6: false,
            allow_insecure_plaintext_auth: true,
        }),
    };
    assert!(matches!(
        probe_node_async_with_plugins(&s5_missing, &secrets, Arc::clone(&noop), None)
            .await
            .failure_class,
        Some(FailureClass::Auth)
    ));

    let hp_missing = NodeConfig {
        id: "hpm".into(),
        name: "HPM".into(),
        enabled: true,
        priority: 1,
        kind: NodeKind::HttpProxy(HttpProxyConfig {
            host: "127.0.0.1".into(),
            port: closed_port,
            username: Some("u".into()),
            password_ref: Some("missing_pw".into()),
            allow_ipv6: false,
            allow_insecure_plaintext_auth: true,
        }),
    };
    assert!(matches!(
        probe_node_async_with_plugins(&hp_missing, &secrets, Arc::clone(&noop), None)
            .await
            .failure_class,
        Some(FailureClass::Auth)
    ));

    let plug_no_reg = NodeConfig {
        id: "p_noreg".into(),
        name: "P".into(),
        enabled: true,
        priority: 1,
        kind: NodeKind::Plugin(PluginNodeConfig {
            plugin_id: "p1".into(),
            config_json: String::new(),
            secret_refs: std::collections::BTreeMap::new(),
            supports_tcp: true,
            supports_udp: false,
            is_encrypted_tunnel: false,
            allow_ipv6: false,
            remote_dns: false,
            desync_mode: TcpDesyncMode::Auto,
        }),
    };
    assert!(
        !probe_node_async_with_plugins(&plug_no_reg, &secrets, Arc::clone(&noop), None)
            .await
            .ok
    );

    // SOCKS5 auth + UDP associate loopback mock (rejects wrong password with auth error or succeeds)
    let Ok(s5_l) = TcpListener::bind("127.0.0.1:0").await else {
        panic!("bind s5");
    };
    let Ok(s5_port) = s5_l.local_addr().map(|a| a.port()) else {
        panic!("port");
    };
    let s5_srv = tokio::spawn(async move {
        for idx in 0..2 {
            let Ok((mut s, _)) = s5_l.accept().await else {
                break;
            };
            let mut greet = [0u8; 4];
            let _ = s.read(&mut greet).await;
            let _ = s.write_all(&[0x05, 0x02]).await; // user/pass auth
            let mut cred = [0u8; 64];
            let _ = s.read(&mut cred).await;
            let _ = s.write_all(&[0x01, 0x00]).await; // auth OK
            let mut req = [0u8; 64];
            let _ = s.read(&mut req).await;
            if idx == 0 {
                let _ = s
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x01, 0xbb])
                    .await;
            } else {
                let _ = s
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x10, 0x00])
                    .await;
            }
        }
    });
    let mut s5_secrets = SecretBundle::default();
    s5_secrets.insert("pw", "secret");
    let s5_auth_node = NodeConfig {
        id: "s5_auth".into(),
        name: "S5A".into(),
        enabled: true,
        priority: 1,
        kind: NodeKind::Socks5(Socks5Config {
            host: "127.0.0.1".into(),
            port: s5_port,
            username: Some("alice".into()),
            password_ref: Some("pw".into()),
            udp_associate: true,
            remote_dns: true,
            allow_ipv6: false,
            allow_insecure_plaintext_auth: true,
        }),
    };
    let s5a_res =
        probe_node_async_with_plugins(&s5_auth_node, &s5_secrets, Arc::clone(&noop), None).await;
    assert!(s5a_res.ok && s5a_res.udp && s5a_res.remote_dns);
    s5_srv.abort();
}
