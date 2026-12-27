//! Opt-in `ProxyIP` / `EdgeTunnel` / generic HTTP proxy pool fetcher & health rotator.
//!
//! Security boundaries:
//! - Only `https://` source URLs are accepted (plain `http://` only for literal loopback IPs in tests).
//! - All resolved/parsed entries reject private/LAN/unspecified/mapped IPs via `is_private_or_lan_ip`.
//! - Responses are bounded (`<= 256 KiB`, `<= 512` entries) with explicit timeouts.
//! - Does NOT hardcode scraping of undocumented proprietary Opera Proxy APIs.

use bootfi_model::TcpDesyncMode;
use std::time::Duration;
use tokio::io::AsyncWriteExt;

use super::cache_connect::*;
use super::parser_fetch::*;

use crate::socket::NoopProtector;
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;

#[test]
fn parse_proxy_pool_filters_private_and_supports_json_and_csv() {
    let raw = "# comment\n198.51.100.10:8443, 127.0.0.1:8080\n192.168.1.5:443\n203.0.113.5\n[2001:db8::1]:2053\n[fe80::1]:443\n";
    let list = parse_proxy_pool_entries(raw, 443, 16);
    assert_eq!(list.len(), 3);
    assert_eq!(list[0].as_host_port(), "198.51.100.10:8443");
    assert_eq!(list[1].as_host_port(), "203.0.113.5:443");
    assert_eq!(list[2].as_host_port(), "[2001:db8::1]:2053");

    let json = r#"["198.51.100.7:443","10.0.0.1:80","edge.example.com:8443"]"#;
    let from_json = parse_proxy_pool_entries(json, 443, 16);
    assert_eq!(from_json.len(), 2);
    assert_eq!(
        build_edgetunnel_worker_url("wss://w.example.com/ws", &from_json[0]),
        "wss://w.example.com/ws?proxyip=198.51.100.7:443"
    );
}

#[tokio::test]
async fn fetch_proxy_pool_over_loopback_filters_private_ips() {
    let Ok(listener) = TcpListener::bind("127.0.0.1:0").await else {
        panic!("bind failed");
    };
    let Ok(addr) = listener.local_addr() else {
        panic!("addr failed");
    };
    let srv = tokio::spawn(async move {
        if let Ok((mut s, _)) = listener.accept().await {
            let mut req = [0u8; 1024];
            let _ = s.read(&mut req).await;
            let body = "127.0.0.1:8080\n198.51.100.22:443\n203.0.113.8:8443\n";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes()).await;
        }
    });
    let entries = match fetch_proxy_pool(
        ProxyPoolFetchReq {
            source_url: &format!("http://{addr}/pool.txt"),
            default_port: 443,
            max_entries: 16,
            sni_override: None,
            auth_token: None,
            desync_mode: TcpDesyncMode::Auto,
            allow_ipv6: false,
            timeout: Duration::from_secs(2),
        },
        &NoopProtector,
    )
    .await
    {
        Ok(e) => e,
        Err(e) => panic!("fetch_proxy_pool failed: {e}"),
    };
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].as_host_port(), "198.51.100.22:443");
    let _ = srv.await;
}

#[test]
fn proxy_pool_cache_ranks_by_health_and_rtt() {
    let cache = ProxyIpPoolCache::default();
    assert!(cache.is_stale(60));
    let e1 = ProxyPoolEntry {
        host: "198.51.100.1".to_string(),
        port: 443,
    };
    let e2 = ProxyPoolEntry {
        host: "198.51.100.2".to_string(),
        port: 443,
    };
    let e3 = ProxyPoolEntry {
        host: "198.51.100.3".to_string(),
        port: 443,
    };
    cache.update(vec![e1.clone(), e2.clone(), e3.clone()]);
    assert!(!cache.is_stale(60));
    cache.record_outcome(&e1, Err(()));
    cache.record_outcome(&e2, Ok(180));
    cache.record_outcome(&e3, Ok(45));
    let ranked = cache.select_best_entries(3);
    assert_eq!(ranked[0].host, "198.51.100.3");
    assert_eq!(ranked[1].host, "198.51.100.2");
}

#[test]
fn parse_subscription_uris_handles_plain_and_base64_and_rejects_private_ips() {
    use base64::Engine as _;
    let plain = "# comment\nsocks5://198.51.100.10:1080\nvless://01020304-0506-0708-090a-0b0c0d0e0f10@203.0.113.5:443?security=reality#n1\nhttp://127.0.0.1:8080\nsocks5://127.0.0.1:1080\n";
    let entries = parse_subscription_uris(plain, 16);
    assert_eq!(entries.len(), 2);
    assert!(entries[0].starts_with("socks5://198.51.100.10:1080"));
    assert!(entries[1].starts_with("vless://"));

    let b64 = base64::engine::general_purpose::STANDARD.encode(plain);
    let decoded_entries = parse_subscription_uris(&b64, 16);
    assert_eq!(decoded_entries.len(), 2);
}

#[tokio::test]
async fn proxy_pool_cache_prune_failure_and_empty_subscription_parsing() {
    assert!(parse_subscription_uris("   \n# comment\n", 8).is_empty());
    assert!(parse_subscription_uris("socks5://192.168.1.1:1080\n", 8).is_empty());
    assert!(parse_subscription_uris("socks5://10.0.0.1:1080\n", 8).is_empty());

    let cache = ProxyIpPoolCache::default();
    assert!(cache.select_best_entries(4).is_empty());
    let e1 = ProxyPoolEntry {
        host: "198.51.100.11".to_string(),
        port: 443,
    };
    cache.update(vec![e1.clone()]);
    cache.record_outcome(&e1, Ok(100));
    cache.record_outcome(&e1, Ok(200));
    assert_eq!(cache.select_best_entries(1).len(), 1);
    cache.update(Vec::new());
    assert!(cache.select_best_entries(4).is_empty());
}
