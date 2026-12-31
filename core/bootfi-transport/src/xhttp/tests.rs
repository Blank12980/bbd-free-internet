//! SplitHTTP (`XHTTP` `packet-up`) relay transport with STMS uplink chunk sizing,
//! optional asymmetric downlink streaming URL, and XMUX connection rotation budgets.

use crate::error::TransportError;
use crate::tls::TlsClientProfile;
use bootfi_model::{LocalCompatProfile, TcpDesyncMode, XhttpRelayConfig};
use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

use super::connect::*;
use super::stream::*;
use super::url_http::*;

use crate::socket::NoopProtector;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::net::TcpListener;

#[test]
fn parse_xhttp_url_rejects_plain_remote_http() {
    assert!(parse_xhttp_relay_url("http://example.com/xhttp").is_err());
    assert!(parse_xhttp_relay_url("ws://example.com/xhttp").is_err());
    assert!(parse_xhttp_relay_url("http://127.0.0.1:8080/up").is_ok());
    let ok = parse_xhttp_relay_url("https://relay.example.com:8443/api/x?foo=1");
    assert!(ok.is_ok());
    if let Ok(p) = ok {
        assert_eq!(p.host, "relay.example.com");
        assert_eq!(p.port, 8443);
        assert_eq!(p.base_path, "/api/x");
        assert_eq!(p.base_query.as_deref(), Some("foo=1"));
        assert!(p.use_tls);
    }

    let proxy_ip = parse_xhttp_relay_url("https://w.example/xhttp?proxyip=1.2.3.4:443");
    assert!(proxy_ip.is_ok());
    if let Ok(p) = proxy_ip {
        assert_eq!(p.base_path, "/xhttp");
        assert_eq!(p.base_query.as_deref(), Some("proxyip=1.2.3.4:443"));
        assert_eq!(
            p.format_request_target("dst=example.com&port=443&sid=abc"),
            "/xhttp?proxyip=1.2.3.4:443&dst=example.com&port=443&sid=abc"
        );
    }
}

#[tokio::test]
async fn xhttp_asymmetric_packet_up_enforces_chunk_cap_and_streams_chunked_downlink() {
    let up_listener = match TcpListener::bind("127.0.0.1:0").await {
        Ok(l) => l,
        Err(e) => panic!("bind up failed: {e}"),
    };
    let dl_listener = match TcpListener::bind("127.0.0.1:0").await {
        Ok(l) => l,
        Err(e) => panic!("bind dl failed: {e}"),
    };
    let Ok(up_addr) = up_listener.local_addr() else {
        panic!("up addr");
    };
    let Ok(dl_addr) = dl_listener.local_addr() else {
        panic!("dl addr");
    };

    let max_seen_chunk = Arc::new(AtomicUsize::new(0));
    let post_count = Arc::new(AtomicUsize::new(0));
    let (echo_tx, mut echo_rx) = mpsc::channel::<Option<Vec<u8>>>(16);

    let max_seen_c = Arc::clone(&max_seen_chunk);
    let post_count_c = Arc::clone(&post_count);
    let up_srv = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = up_listener.accept().await else {
                break;
            };
            let max_seen_i = Arc::clone(&max_seen_c);
            let post_count_i = Arc::clone(&post_count_c);
            let echo_tx_i = echo_tx.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    let hdr_end = loop {
                        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break Some(p);
                        }
                        let Ok(n) = s.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    };
                    let Some(end) = hdr_end else {
                        return;
                    };
                    let head = String::from_utf8_lossy(&buf[..end]).to_string();
                    let cl = head
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.trim()
                                .eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    let body_start = end + 4;
                    while buf.len() < body_start + cl {
                        let Ok(n) = s.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    }
                    let body = buf[body_start..body_start + cl].to_vec();
                    buf.drain(..body_start + cl);
                    if !body.is_empty() {
                        max_seen_i.fetch_max(body.len(), Ordering::Relaxed);
                        post_count_i.fetch_add(1, Ordering::Relaxed);
                        let _ = echo_tx_i.send(Some(body)).await;
                    }
                    let is_close = head.lines().next().is_some_and(|l| l.contains("close=1"));
                    let resp = "HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n";
                    if s.write_all(resp.as_bytes()).await.is_err() {
                        return;
                    }
                    if is_close {
                        let _ = echo_tx_i.send(None).await;
                        return;
                    }
                }
            });
        }
    });

    let dl_srv = tokio::spawn(async move {
        let Ok((mut s, _)) = dl_listener.accept().await else {
            return;
        };
        let mut req = [0u8; 2048];
        let _ = s.read(&mut req).await;
        let hdr = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
        if s.write_all(hdr.as_bytes()).await.is_err() {
            return;
        }
        while let Some(Some(chunk)) = echo_rx.recv().await {
            let prefix = format!("{:x}\r\n", chunk.len());
            if s.write_all(prefix.as_bytes()).await.is_err()
                || s.write_all(&chunk).await.is_err()
                || s.write_all(b"\r\n").await.is_err()
            {
                return;
            }
        }
        let _ = s.write_all(b"0\r\n\r\n").await;
    });

    let cfg = XhttpRelayConfig {
        url: format!("http://{up_addr}/up"),
        backup_urls: Vec::new(),
        download_url: Some(format!("http://{dl_addr}/dn")),
        sni_override: None,
        auth_token_ref: None,
        desync_mode: TcpDesyncMode::Auto,
        allow_ipv6: false,
        max_packet_up_bytes: 1024,
        xmux_max_connections: 2,
        xmux_max_requests: 10,
        http2: false,
        h2_header_fragmentation: false,
    };
    let mut tunnel = match connect_xhttp_relay(
        XhttpRelayConnectReq {
            cfg: &cfg,
            target_host: "example.com",
            target_port: 443,
            auth_token: Some("tok"),
            tls_profile: &TlsClientProfile::default(),
            compat: &LocalCompatProfile::default(),
            edge_override: None,
            outer_desync_override: None,
            allow_cf_edge_discovery: true,
            allow_outer_desync_cascade: false,
            timeout: Duration::from_secs(3),
        },
        Arc::new(NoopProtector),
    )
    .await
    {
        Ok(t) => t,
        Err(e) => panic!("connect_xhttp_relay failed: {e}"),
    };

    let payload: Vec<u8> = (0..3500usize).map(|i| (i % 251) as u8).collect();
    if let Err(e) = tunnel.write_all(&payload).await {
        panic!("write_all failed: {e}");
    }
    if let Err(e) = tunnel.flush().await {
        panic!("flush failed: {e}");
    }
    if let Err(e) = tunnel.shutdown().await {
        panic!("shutdown failed: {e}");
    }

    let mut received = Vec::new();
    if let Err(e) = tunnel.read_to_end(&mut received).await {
        panic!("read_to_end failed: {e}");
    }
    assert_eq!(received, payload);
    assert!(max_seen_chunk.load(Ordering::Relaxed) <= 1024);
    assert!(post_count.load(Ordering::Relaxed) >= 4);

    up_srv.abort();
    let _ = dl_srv.await;
}

#[tokio::test]
async fn xhttp_rejects_401_with_auth_error() {
    let listener = match TcpListener::bind("127.0.0.1:0").await {
        Ok(l) => l,
        Err(e) => panic!("bind failed: {e}"),
    };
    let Ok(addr) = listener.local_addr() else {
        panic!("addr");
    };
    tokio::spawn(async move {
        if let Ok((mut s, _)) = listener.accept().await {
            let mut req = [0u8; 1024];
            let _ = s.read(&mut req).await;
            let _ = s
                .write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n")
                .await;
        }
    });
    let cfg = XhttpRelayConfig {
        url: format!("http://{addr}/up"),
        download_url: None,
        sni_override: None,
        auth_token_ref: None,
        desync_mode: TcpDesyncMode::Auto,
        allow_ipv6: false,
        max_packet_up_bytes: 12_288,
        xmux_max_connections: 1,
        xmux_max_requests: 100,
        backup_urls: Vec::new(),
        http2: false,
        h2_header_fragmentation: false,
    };
    let res = connect_xhttp_relay(
        XhttpRelayConnectReq {
            cfg: &cfg,
            target_host: "example.com",
            target_port: 443,
            auth_token: Some("bad"),
            tls_profile: &TlsClientProfile::default(),
            compat: &LocalCompatProfile::default(),
            edge_override: None,
            outer_desync_override: None,
            allow_cf_edge_discovery: true,
            allow_outer_desync_cascade: false,
            timeout: Duration::from_secs(2),
        },
        Arc::new(NoopProtector),
    )
    .await;
    assert!(matches!(res, Err(TransportError::Auth(_))));
}

#[test]
fn migrate_url_validation_and_rotator_behave_safely() {
    assert_eq!(
        validate_migrate_url("https://relay2.example.com/up"),
        Some("https://relay2.example.com/up".to_string())
    );
    assert_eq!(validate_migrate_url("http://relay2.example.com/up"), None);
    assert_eq!(validate_migrate_url("https://127.0.0.1/up"), None);
    assert_eq!(validate_migrate_url("https://192.168.1.1/up"), None);
    assert_eq!(validate_migrate_url("https://localhost/up"), None);

    let rot = RelayUrlRotator::new(
        "https://primary.example.com/up",
        &["https://backup.example.com/up".to_string()],
    );
    assert_eq!(
        rot.current().as_deref(),
        Some("https://primary.example.com/up")
    );
    assert_eq!(
        rot.advance().as_deref(),
        Some("https://backup.example.com/up")
    );
    assert!(rot.promote_migrated("https://v2.primary.example.com/up"));
    assert_eq!(
        rot.current().as_deref(),
        Some("https://v2.primary.example.com/up")
    );
    assert!(!rot.promote_migrated("https://evil.attacker.example/hijack"));
    assert!(!rot.promote_migrated("https://10.0.0.1/evil"));
}

#[tokio::test]
async fn xhttp_captures_migrate_url_header() {
    let Ok(listener) = TcpListener::bind("127.0.0.1:0").await else {
        panic!("bind failed");
    };
    let Ok(addr) = listener.local_addr() else {
        panic!("addr failed");
    };
    tokio::spawn(async move {
        if let Ok((mut s, _)) = listener.accept().await {
            let mut req = [0u8; 1024];
            let _ = s.read(&mut req).await;
            let _ = s
                .write_all(
                    b"HTTP/1.1 200 OK\r\nX-Bootfi-Migrate-Url: https://next.example.com/x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
                )
                .await;
        }
    });
    let cfg = XhttpRelayConfig {
        url: format!("http://{addr}/up"),
        download_url: None,
        sni_override: None,
        auth_token_ref: None,
        desync_mode: TcpDesyncMode::Auto,
        allow_ipv6: false,
        max_packet_up_bytes: 12_288,
        xmux_max_connections: 1,
        xmux_max_requests: 100,
        backup_urls: Vec::new(),
        http2: false,
        h2_header_fragmentation: false,
    };
    let Ok(tunnel) = connect_xhttp_relay(
        XhttpRelayConnectReq {
            cfg: &cfg,
            target_host: "example.com",
            target_port: 443,
            auth_token: None,
            tls_profile: &TlsClientProfile::default(),
            compat: &LocalCompatProfile::default(),
            edge_override: None,
            outer_desync_override: None,
            allow_cf_edge_discovery: true,
            allow_outer_desync_cascade: false,
            timeout: Duration::from_secs(2),
        },
        Arc::new(NoopProtector),
    )
    .await
    else {
        panic!("connect failed");
    };
    assert_eq!(
        validate_migrate_url_same_origin("https://sub.example.com/x", "example.com"),
        Some("https://sub.example.com/x".to_string())
    );
    assert_eq!(
        validate_migrate_url_same_origin("https://evil.example.org/x", "example.com"),
        None
    );
    assert_eq!(
        tunnel.last_migrate_url(),
        None,
        "cross-origin migrate URL from 127.0.0.1 must be rejected"
    );
}

#[tokio::test]
async fn xhttp_helpers_head_body_bounds_and_probe() {
    let Ok(v6) = parse_xhttp_relay_url("https://[2001:db8::1]/x") else {
        panic!("v6 url");
    };
    assert_eq!(v6.host_header(), "[2001:db8::1]");
    let Ok(custom_port) = parse_xhttp_relay_url("https://relay.example:9443/x") else {
        panic!("port url");
    };
    assert_eq!(custom_port.host_header(), "relay.example:9443");
    assert!(is_valid_xhttp_edge_ip(IpAddr::V4(std::net::Ipv4Addr::new(
        1, 1, 1, 1
    ))));
    assert!(!is_valid_xhttp_edge_ip(IpAddr::V4(
        std::net::Ipv4Addr::new(127, 0, 0, 1)
    )));
    assert_eq!(format_auth_header(None).ok(), Some(String::new()));
    assert!(format_auth_header(Some("bad\r\ntok")).is_err());
    assert_eq!(
        transport_to_io(TransportError::Auth("a".into())).kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        transport_to_io(TransportError::Timeout("t".into())).kind(),
        io::ErrorKind::TimedOut
    );

    // read_http_response_head + read_http_body_bounded: content-length, chunked, over-limit, EOF.
    let (mut c1, mut s1) = tokio::io::duplex(256);
    let _ = s1
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
        .await;
    drop(s1);
    let Ok(head1) = read_http_response_head(&mut c1, Duration::from_secs(1), "t1").await else {
        panic!("head1");
    };
    assert_eq!(
        read_http_body_bounded(&mut c1, &head1, 10, Duration::from_secs(1), "t1")
            .await
            .ok(),
        Some(b"hello".to_vec())
    );
    assert!(
        read_http_body_bounded(&mut c1, &head1, 3, Duration::from_secs(1), "t1")
            .await
            .is_err()
    );

    let (mut c2, mut s2) = tokio::io::duplex(256);
    let _ = s2
        .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n")
        .await;
    drop(s2);
    let Ok(head2) = read_http_response_head(&mut c2, Duration::from_secs(1), "t2").await else {
        panic!("head2");
    };
    assert_eq!(
        read_http_body_bounded(&mut c2, &head2, 10, Duration::from_secs(1), "t2")
            .await
            .ok(),
        Some(b"abc".to_vec())
    );

    let (mut c3, mut s3) = tokio::io::duplex(256);
    let _ = s3.write_all(b"HTTP/1.1 200 OK\r\n").await;
    drop(s3);
    assert!(
        read_http_response_head(&mut c3, Duration::from_secs(1), "t3")
            .await
            .is_err()
    );

    // Loopback probe_xhttp_relay.
    let Ok(listener) = TcpListener::bind("127.0.0.1:0").await else {
        panic!("bind");
    };
    let Ok(addr) = listener.local_addr() else {
        panic!("addr");
    };
    let srv = tokio::spawn(async move {
        if let Ok((mut s, _)) = listener.accept().await {
            let mut req = [0u8; 1024];
            let _ = s.read(&mut req).await;
            let _ = s
                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .await;
        }
    });
    let cfg = XhttpRelayConfig {
        url: format!("http://{addr}/up"),
        download_url: None,
        sni_override: None,
        auth_token_ref: None,
        desync_mode: TcpDesyncMode::Auto,
        allow_ipv6: false,
        max_packet_up_bytes: 1024,
        xmux_max_connections: 1,
        xmux_max_requests: 10,
        backup_urls: Vec::new(),
        http2: false,
        h2_header_fragmentation: false,
    };
    assert!(probe_xhttp_relay(
        &cfg,
        None,
        &TlsClientProfile::default(),
        Duration::from_secs(2),
        Arc::new(NoopProtector),
    )
    .await
    .is_err());
    let _ = srv.await;
}
