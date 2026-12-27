use crate::socket::SharedProtector;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;

use super::cache::*;
use super::prefix::*;

use crate::NoopProtector;
use tokio::net::TcpListener;

#[test]
fn whatsapp_mmx_host_filter_allows_cluster_and_excludes_chat_or_regional_media() {
    for host in [
        "mmg.whatsapp.net",
        "MMG.WHATSAPP.NET.",
        "www.whatsapp.com",
        "web.whatsapp.com",
        "pps.whatsapp.net",
        "static.whatsapp.net",
        "mmx-ds.cdn.whatsapp.net",
        "whatsapp.com",
        "whatsapp.net",
    ] {
        assert!(is_whatsapp_mmx_eligible_host(host), "expected {host} true");
    }

    for host in [
        "e1.whatsapp.net",
        "e16.whatsapp.net",
        "g.whatsapp.net",
        "chat.cdn.whatsapp.net",
        "media-arn2-1.cdn.whatsapp.net",
        "media.fhel3-1.fna.whatsapp.net",
        "example.com",
        "",
    ] {
        assert!(
            !is_whatsapp_mmx_eligible_host(host),
            "expected {host} false"
        );
    }
}

#[test]
fn whatsapp_prefix_grouping_uses_v4_16_and_v6_48() {
    let legacy_31 = IpAddr::V4(Ipv4Addr::new(31, 13, 72, 52));
    let legacy_157_a = IpAddr::V4(Ipv4Addr::new(157, 240, 0, 60));
    let legacy_157_b = IpAddr::V4(Ipv4Addr::new(157, 240, 205, 60));
    let edge_57 = IpAddr::V4(Ipv4Addr::new(57, 144, 65, 32));
    let edge_57_b = IpAddr::V4(Ipv4Addr::new(57, 144, 245, 32));

    assert!(is_same_whatsapp_blocked_prefix(legacy_157_a, legacy_157_b));
    assert!(is_same_whatsapp_blocked_prefix(edge_57, edge_57_b));
    assert!(!is_same_whatsapp_blocked_prefix(legacy_31, legacy_157_a));
    assert!(!is_same_whatsapp_blocked_prefix(legacy_31, edge_57));
    assert!(!is_same_whatsapp_blocked_prefix(legacy_157_a, edge_57));

    let v6a = IpAddr::V6(Ipv6Addr::new(0x2a03, 0x2880, 0xf277, 0x01cd, 0, 0, 0, 1));
    let v6b = IpAddr::V6(Ipv6Addr::new(0x2a03, 0x2880, 0xf277, 0x0200, 0, 0, 0, 2));
    let v6c = IpAddr::V6(Ipv6Addr::new(0x2a03, 0x2880, 0xf31a, 0x0120, 0, 0, 0, 1));
    assert!(is_same_whatsapp_blocked_prefix(v6a, v6b));
    assert!(!is_same_whatsapp_blocked_prefix(v6a, v6c));
}

#[test]
fn prioritize_distinct_prefix_ips_filters_and_orders_v4_16_first() {
    let raw = vec![
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(157, 240, 0, 60)),
        IpAddr::V4(Ipv4Addr::new(57, 144, 65, 32)),
        IpAddr::V4(Ipv4Addr::new(57, 144, 245, 32)),
        IpAddr::V4(Ipv4Addr::new(31, 13, 72, 52)),
        IpAddr::V6(Ipv6Addr::new(0x2a03, 0x2880, 0xf277, 0x01cd, 0, 0, 0, 1)),
    ];
    let excluded = [IpAddr::V4(Ipv4Addr::new(157, 240, 205, 60))];
    let out = prioritize_distinct_prefix_ips(raw, &excluded, 6);
    assert_eq!(
        out,
        vec![
            IpAddr::V4(Ipv4Addr::new(57, 144, 65, 32)),
            IpAddr::V4(Ipv4Addr::new(31, 13, 72, 52)),
            IpAddr::V4(Ipv4Addr::new(57, 144, 245, 32)),
            IpAddr::V6(Ipv6Addr::new(0x2a03, 0x2880, 0xf277, 0x01cd, 0, 0, 0, 1)),
        ]
    );
}

#[test]
fn whatsapp_vip_cache_hit_invalidate_and_generation_reset_work() {
    let cache = WhatsappVipFallbackCache::default();
    let blocked_vip = IpAddr::V4(Ipv4Addr::new(157, 240, 0, 60));
    let same_block_vip = IpAddr::V4(Ipv4Addr::new(157, 240, 205, 60));
    let working_vip = IpAddr::V4(Ipv4Addr::new(57, 144, 65, 32));

    assert_eq!(cache.cached_ip(1, blocked_vip), None);
    cache.record_working_ip(1, blocked_vip, same_block_vip);
    cache.record_working_ip(1, blocked_vip, IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)));
    assert_eq!(cache.cached_ip(1, blocked_vip), None);

    cache.record_working_ip(1, blocked_vip, working_vip);
    assert_eq!(cache.cached_ip(1, blocked_vip), Some(working_vip));
    assert_eq!(cache.cached_ip(1, same_block_vip), Some(working_vip));

    cache.invalidate_vip_ip(1, working_vip);
    assert_eq!(cache.cached_ip(1, blocked_vip), None);

    cache.record_working_ip(1, blocked_vip, working_vip);
    assert_eq!(cache.cached_ip(2, blocked_vip), None);
}

#[tokio::test]
async fn whatsapp_vip_cache_resolve_and_connect_uses_cached_ip(
) -> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let local_port = listener.local_addr()?.port();
    let blocked_vip = IpAddr::V4(Ipv4Addr::new(157, 240, 0, 60));
    let cache = WhatsappVipFallbackCache::default();
    {
        let mut inner = cache.inner.lock();
        inner.net_gen = 7;
        inner.prefix_to_ip.insert(
            wa_prefix_key(blocked_vip),
            (IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), Instant::now()),
        );
    }

    let accept_task = tokio::spawn(async move { listener.accept().await });
    let protector: SharedProtector = Arc::new(NoopProtector);
    let (stream, connected_ip) = cache
        .resolve_and_connect(crate::google_gfe::FallbackConnectReq {
            net_gen: 7,
            blocked_ip: blocked_vip,
            port: local_port,
            allow_ipv6: true,
            timeout: Duration::from_millis(1000),
            protector,
            tcp_mss: None,
            tcp_window_clamp: None,
        })
        .await?;
    assert_eq!(connected_ip, IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)));
    drop(stream);
    assert!(accept_task.await?.is_ok());
    Ok(())
}

#[test]
fn whatsapp_chat_host_filter_and_fallback_addrs_work() {
    assert!(is_whatsapp_chat_host("e1.whatsapp.net"));
    assert!(is_whatsapp_chat_host("e16.whatsapp.net."));
    assert!(is_whatsapp_chat_host("g.whatsapp.net"));
    assert!(is_whatsapp_chat_host("chat.cdn.whatsapp.net"));
    assert!(!is_whatsapp_chat_host("mmx-ds.cdn.whatsapp.net"));
    assert!(!is_whatsapp_chat_host("web.whatsapp.com"));
    assert!(!is_whatsapp_chat_host("eabc.whatsapp.net"));

    let blocked = IpAddr::V4(Ipv4Addr::new(157, 240, 0, 60));
    let addrs = whatsapp_chat_fallback_addrs(blocked, 443);
    assert_eq!(addrs[0], SocketAddr::new(blocked, 5222));
    assert!(addrs
        .iter()
        .any(|a| !is_same_whatsapp_blocked_prefix(a.ip(), blocked)));
}

#[tokio::test]
async fn whatsapp_noise_probe_validates_server_hello_and_rejects_http_or_eof(
) -> Result<(), Box<dyn std::error::Error>> {
    use tokio::io::AsyncWriteExt;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let srv = tokio::spawn(async move {
        // 1. Valid Noise ServerHello
        let (mut s1, _) = listener.accept().await?;
        let mut req = [0u8; 43];
        tokio::io::AsyncReadExt::read_exact(&mut s1, &mut req).await?;
        assert_eq!(&req[..7], b"WA\x06\x03\x00\x00\x24");
        assert_eq!(&req[7..11], &[0x12, 0x22, 0x0a, 0x20]);
        let mut resp = vec![0x00, 0x00, 0x40, 0x1a, 0x3e];
        resp.resize(3 + 0x40, 0x55);
        s1.write_all(&resp).await?;
        s1.shutdown().await?;

        // 2. HTTP redirect (DPI block page)
        let (mut s2, _) = listener.accept().await?;
        let mut req2 = [0u8; 43];
        tokio::io::AsyncReadExt::read_exact(&mut s2, &mut req2).await?;
        s2.write_all(b"HTTP/1.1 302 Found\r\n\r\n").await?;
        s2.shutdown().await?;

        // 3. Immediate EOF / reset
        let (mut s3, _) = listener.accept().await?;
        s3.shutdown().await?;
        Ok::<(), std::io::Error>(())
    });

    let mut c1 = TcpStream::connect(addr).await?;
    assert!(
        verify_whatsapp_noise_over_tcp(&mut c1, Duration::from_millis(800))
            .await
            .is_ok()
    );

    let mut c2 = TcpStream::connect(addr).await?;
    assert!(
        verify_whatsapp_noise_over_tcp(&mut c2, Duration::from_millis(800))
            .await
            .is_err()
    );

    let mut c3 = TcpStream::connect(addr).await?;
    assert!(
        verify_whatsapp_noise_over_tcp(&mut c3, Duration::from_millis(800))
            .await
            .is_err()
    );

    srv.await??;
    Ok(())
}
