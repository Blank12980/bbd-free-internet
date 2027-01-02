use crate::error::TransportError;
use crate::tls::TlsClientProfile;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::cache::*;
use super::pool::exchange_keepalive_doh_over_stream;
use super::resolvers::*;
use super::wire::*;

#[test]
fn iter3_doh_rejects_captive_portal_html_and_truncated_content_length() {
    let Ok(query) = build_dns_query(0x1234, "example.com", 1) else {
        panic!("build_dns_query failed");
    };
    let Some(valid_resp) = build_dns_error_response(&query, 0) else {
        panic!("build_dns_error_response failed");
    };

    let html_portal =
        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html><body>Login</body></html>";
    assert!(matches!(
        parse_doh_http_response(html_portal, &query),
        Err(TransportError::Protocol(_))
    ));

    let mut truncated = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n",
        valid_resp.len() + 8
    )
    .into_bytes();
    truncated.extend_from_slice(&valid_resp);
    assert!(matches!(
        parse_doh_http_response(&truncated, &query),
        Err(TransportError::Protocol(msg)) if msg.contains("truncated")
    ));

    let mut wrong_id_resp = valid_resp.clone();
    wrong_id_resp[0] ^= 0xFF;
    let mut wrong_id_http = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
        wrong_id_resp.len()
    )
    .into_bytes();
    wrong_id_http.extend_from_slice(&wrong_id_resp);
    assert!(matches!(
        parse_doh_http_response(&wrong_id_http, &query),
        Err(TransportError::Protocol(msg)) if msg.contains("transaction ID")
    ));

    let mut ok_http = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
        valid_resp.len()
    )
    .into_bytes();
    ok_http.extend_from_slice(&valid_resp);
    assert_eq!(
        parse_doh_http_response(&ok_http, &query).ok(),
        Some(valid_resp.clone())
    );

    let chunked = format!(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n",
        valid_resp.len()
    );
    let mut chunked_bytes = chunked.into_bytes();
    chunked_bytes.extend_from_slice(&valid_resp);
    chunked_bytes.extend_from_slice(b"\r\n0\r\n\r\n");
    assert_eq!(
        parse_doh_http_response(&chunked_bytes, &query).ok(),
        Some(valid_resp)
    );
}

#[tokio::test]
async fn iter3_tcp_dns_rejects_mismatched_and_non_qr_wire_responses() {
    let Ok(query) = build_dns_query(0x4321, "example.org", 1) else {
        panic!("build_dns_query failed");
    };
    let Some(mut valid_resp) = build_dns_error_response(&query, 0) else {
        panic!("build_dns_error_response failed");
    };

    let (mut client, mut server) = tokio::io::duplex(512);
    let bad_payload = b"<html>login!</html>".to_vec();
    let server_task = tokio::spawn(async move {
        let mut req_buf = [0u8; 256];
        let _ = server.read(&mut req_buf).await;
        let len = (bad_payload.len() as u16).to_be_bytes();
        let _ = server.write_all(&len).await;
        let _ = server.write_all(&bad_payload).await;
    });
    assert!(matches!(
        resolve_dns_tcp_over_stream(&mut client, &query, Duration::from_secs(2)).await,
        Err(TransportError::Protocol(_))
    ));
    let _ = server_task.await;

    valid_resp[0] = 0x43;
    valid_resp[1] = 0x21;
    let expected = valid_resp.clone();
    let (mut client2, mut server2) = tokio::io::duplex(512);
    let server_task2 = tokio::spawn(async move {
        let mut req_buf = [0u8; 256];
        let _ = server2.read(&mut req_buf).await;
        let len = (valid_resp.len() as u16).to_be_bytes();
        let _ = server2.write_all(&len).await;
        let _ = server2.write_all(&valid_resp).await;
    });
    assert_eq!(
        resolve_dns_tcp_over_stream(&mut client2, &query, Duration::from_secs(2))
            .await
            .ok(),
        Some(expected)
    );
    let _ = server_task2.await;
}

fn build_a_response(id: u16, host: &str, ips: &[Ipv4Addr], ttl: u32) -> Vec<u8> {
    let Ok(mut pkt) = build_dns_query(id, host, 1) else {
        panic!("query failed");
    };
    pkt[2] = 0x81;
    pkt[3] = 0x80;
    pkt[6..8].copy_from_slice(&(ips.len() as u16).to_be_bytes());
    for ip in ips {
        // Compression pointer to question name at offset 12.
        pkt.extend_from_slice(&[0xc0, 0x0c]);
        pkt.extend_from_slice(&1u16.to_be_bytes()); // A
        pkt.extend_from_slice(&1u16.to_be_bytes()); // IN
        pkt.extend_from_slice(&ttl.to_be_bytes());
        pkt.extend_from_slice(&4u16.to_be_bytes());
        pkt.extend_from_slice(&ip.octets());
    }
    pkt
}

fn build_aaaa_response(id: u16, host: &str, ips: &[Ipv6Addr], ttl: u32) -> Vec<u8> {
    let Ok(mut pkt) = build_dns_query(id, host, 28) else {
        panic!("query failed");
    };
    pkt[2] = 0x81;
    pkt[3] = 0x80;
    pkt[6..8].copy_from_slice(&(ips.len() as u16).to_be_bytes());
    for ip in ips {
        pkt.extend_from_slice(&[0xc0, 0x0c]);
        pkt.extend_from_slice(&28u16.to_be_bytes()); // AAAA
        pkt.extend_from_slice(&1u16.to_be_bytes()); // IN
        pkt.extend_from_slice(&ttl.to_be_bytes());
        pkt.extend_from_slice(&16u16.to_be_bytes());
        pkt.extend_from_slice(&ip.octets());
    }
    pkt
}

#[test]
fn dns_wire_helpers_cache_rebinding_and_chunked_edges() {
    assert_eq!(parse_dns_question(&[0; 11]), None);
    let Ok(q) = build_dns_query(0x1122, "Example.COM.", 1) else {
        panic!("build_dns_query");
    };
    assert_eq!(
        parse_dns_question(&q),
        Some((0x1122, "example.com".to_string(), 1))
    );
    assert!(build_dns_query(1, "", 1).is_err());
    assert!(build_dns_query(1, &"a".repeat(64), 1).is_err());

    // Self-referential compression pointer loop & reserved label type fail closed.
    let mut loop_pkt = vec![0u8; 16];
    loop_pkt[12] = 0xc0;
    loop_pkt[13] = 0x0c;
    assert_eq!(decode_dns_name(&loop_pkt, 12), None);
    let mut reserved_pkt = vec![0u8; 16];
    reserved_pkt[12] = 0x40;
    assert_eq!(decode_dns_name(&reserved_pkt, 12), None);

    // order_verified_answers reorders verified public IPs and skips private ones.
    let ip1 = Ipv4Addr::new(93, 184, 216, 34);
    let ip2 = Ipv4Addr::new(151, 101, 1, 69);
    let ip3 = Ipv4Addr::new(104, 16, 132, 229);
    let mut resp = build_a_response(0x0102, "example.com", &[ip1, ip2, ip3], 120);
    assert!(order_verified_answers(
        &mut resp,
        "example.com",
        &[
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            IpAddr::V4(ip3),
            IpAddr::V4(ip2),
        ],
    )
    .is_some());
    let Some((ordered, ttl)) = extract_dns_answers(&resp) else {
        panic!("extract_dns_answers");
    };
    assert_eq!(
        ordered,
        vec![IpAddr::V4(ip3), IpAddr::V4(ip2), IpAddr::V4(ip1)]
    );
    assert_eq!(ttl, 120);
    assert_eq!(extract_dns_min_ttl(&resp), Some(120));
    assert_eq!(dns_response_rcode(&resp), Some(0));

    // Zero-TTL preserved by extract_dns_min_ttl, nodata returns RCODE=0, error returns RCODE=2.
    let zero_ttl = build_a_response(0x0103, "zero.example", &[ip1], 0);
    assert_eq!(extract_dns_min_ttl(&zero_ttl), Some(0));
    let Some(nodata) = build_dns_nodata_response(&q) else {
        panic!("nodata");
    };
    assert_eq!(dns_response_rcode(&nodata), Some(0));
    assert_eq!(extract_dns_answers(&nodata), Some((vec![], 60)));
    let Some(servfail) = build_dns_error_response(&q, 2) else {
        panic!("servfail");
    };
    assert_eq!(dns_response_rcode(&servfail), Some(2));
    assert_eq!(build_dns_error_response(&[0; 5], 2), None);
    assert_eq!(dns_response_rcode(&[0; 2]), None);

    // AAAA answer parsing and reordering.
    let v6_a = Ipv6Addr::new(0x2606, 0x2800, 0x220, 1, 0x248, 0x1893, 0x25c8, 0x1946);
    let v6_b = Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0x6810, 0x84e5);
    let mut resp6 = build_aaaa_response(0x2233, "example.com", &[v6_a, v6_b], 999);
    assert!(order_verified_answers(&mut resp6, "example.com", &[IpAddr::V6(v6_b)]).is_some());
    let Some((ordered6, clamped_ttl)) = extract_dns_answers(&resp6) else {
        panic!("extract_dns_answers v6");
    };
    assert_eq!(ordered6, vec![IpAddr::V6(v6_b), IpAddr::V6(v6_a)]);
    assert_eq!(clamped_ttl, 300);

    // DNS rebinding checks for A, AAAA, SVCB ipv4hint/ipv6hint, and local domains.
    let rebind_v4 = build_a_response(1, "evil.example", &[Ipv4Addr::new(10, 0, 0, 1)], 60);
    assert!(has_dns_rebinding_answer(&rebind_v4, "evil.example"));
    assert!(!has_dns_rebinding_answer(&rebind_v4, "router.local"));
    assert!(!has_dns_rebinding_answer(&rebind_v4, "host.home.arpa"));
    assert!(!has_dns_rebinding_answer(&resp, "example.com"));

    let rebind_v6 = build_aaaa_response(1, "evil6.example", &[Ipv6Addr::LOCALHOST], 60);
    assert!(has_dns_rebinding_answer(&rebind_v6, "evil6.example"));

    let Ok(mut svcb_resp) = build_dns_query(1, "svcb.example", 65) else {
        panic!("svcb query");
    };
    svcb_resp[2] = 0x81;
    svcb_resp[3] = 0x80;
    svcb_resp[6..8].copy_from_slice(&1u16.to_be_bytes());
    let mut rdata = vec![0x00, 0x01, 0x00]; // priority=1, target="."
    rdata.extend_from_slice(&4u16.to_be_bytes()); // ipv4hint
    rdata.extend_from_slice(&4u16.to_be_bytes());
    rdata.extend_from_slice(&[192, 168, 1, 10]);
    rdata.extend_from_slice(&6u16.to_be_bytes()); // ipv6hint
    rdata.extend_from_slice(&16u16.to_be_bytes());
    rdata.extend_from_slice(&Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 1).octets());
    svcb_resp.extend_from_slice(&[0xc0, 0x0c]);
    svcb_resp.extend_from_slice(&65u16.to_be_bytes());
    svcb_resp.extend_from_slice(&1u16.to_be_bytes());
    svcb_resp.extend_from_slice(&60u32.to_be_bytes());
    svcb_resp.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    svcb_resp.extend_from_slice(&rdata);
    assert!(has_dns_rebinding_answer(&svcb_resp, "svcb.example"));
    assert!(extract_svcb_ip_hints(&[0, 1]).is_none());
    assert!(has_dns_rebinding_answer(
        &svcb_resp[..svcb_resp.len() - 3],
        "svcb.example"
    ));

    // IsolatedDnsCache enforces zero-TTL skip, expiration, entry cap, and query ID rewrite.
    let cache = IsolatedDnsCache::with_limits(2, 512);
    assert!(cache.is_empty());
    let k1 = DnsCacheKey::new(1, 1, "A.Example", 1);
    let k2 = DnsCacheKey::for_node(1, 1, "n1", "b.example", 1);
    let k3 = DnsCacheKey::for_node_and_dns(1, 1, "n1", 42, "c.example", 1);
    cache.insert(k1.clone(), resp.clone(), 0, 1_000);
    assert_eq!(cache.len(), 0);
    cache.insert(k1.clone(), resp.clone(), 10, 1_000);
    assert_eq!(cache.len(), 1);
    assert!(cache.total_bytes() > 0);
    let Some(hit) = cache.get(&k1, 5_000, 0xbeef) else {
        panic!("cache hit");
    };
    assert_eq!(&hit[..2], &[0xbe, 0xef]);
    assert_eq!(cache.get(&k1, 11_000, 0xbeef), None);
    assert_eq!(cache.len(), 0);
    cache.insert(k1.clone(), resp.clone(), 60, 20_000);
    cache.insert(k2.clone(), resp.clone(), 60, 20_000);
    cache.insert(k3.clone(), resp.clone(), 60, 20_000);
    assert_eq!(cache.len(), 2);
    assert_eq!(cache.get(&k1, 20_000, 1), None);
    assert!(cache.get(&k2, 20_000, 2).is_some());
    cache.clear();
    assert!(cache.is_empty());
    assert_eq!(cache.total_bytes(), 0);

    // validate_dns_wire_response & decode_http_chunked_body error paths.
    assert!(validate_dns_wire_response(&q, &[0; 4]).is_err());
    let mut wrong_q = build_a_response(0x1122, "other.com", &[ip1], 60);
    assert!(validate_dns_wire_response(&q, &wrong_q).is_err());
    wrong_q[4..6].copy_from_slice(&2u16.to_be_bytes());
    assert!(validate_dns_wire_response(&q, &wrong_q).is_err());
    assert!(decode_http_chunked_body(b"zz\r\n").is_err());
    assert!(decode_http_chunked_body(b"4\r\nab\r\n").is_err());
    assert!(decode_http_chunked_body(b"2\r\nab\r\n").is_err());
    assert!(decode_http_chunked_body(b"2;ext=1\r\nhi\r\n0\r\n\r\n").is_ok());
    assert!(parse_doh_http_response(b"no-header-end", &q).is_err());
    assert!(parse_doh_http_response(b"HTTP/1.1 500 Err\r\n\r\n", &q).is_err());
}

#[tokio::test]
async fn dns_udp_dot_and_doh_loopback_resolvers() {
    let Ok(query) = build_dns_query(0x7788, "example.com", 1) else {
        panic!("query");
    };
    let resp = build_a_response(
        0x7788,
        "example.com",
        &[Ipv4Addr::new(93, 184, 216, 34)],
        60,
    );

    // UDP loopback (sends one stale packet with wrong ID before the real answer).
    let Ok(udp_srv) = tokio::net::UdpSocket::bind("127.0.0.1:0").await else {
        panic!("udp bind");
    };
    let Ok(udp_addr) = udp_srv.local_addr() else {
        panic!("udp addr");
    };
    let resp_udp = resp.clone();
    let udp_task = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        if let Ok((_n, peer)) = udp_srv.recv_from(&mut buf).await {
            let _ = udp_srv.send_to(&[0u8; 4], peer).await;
            let mut wrong_id = resp_udp.clone();
            wrong_id[0] ^= 0xff;
            let _ = udp_srv.send_to(&wrong_id, peer).await;
            let _ = udp_srv.send_to(&resp_udp, peer).await;
        }
    });
    let got_udp = resolve_dns_udp(
        udp_addr,
        &query,
        Duration::from_secs(2),
        &crate::socket::NoopProtector,
    )
    .await;
    assert_eq!(got_udp.ok(), Some(resp.clone()));
    let _ = udp_task.await;

    // DoT & DoH over loopback TLS fixture.
    let Ok((cert_pem, server_config)) = crate::hysteria2::tests::build_loopback_tls_fixture(false)
    else {
        panic!("tls fixture");
    };
    let mut tls_profile = TlsClientProfile::default();
    tls_profile.extra_roots_pem.push(cert_pem);
    let acceptor = tokio_rustls::TlsAcceptor::from(server_config);

    // DoT loopback.
    let Ok(dot_listener) = tokio::net::TcpListener::bind("127.0.0.1:0").await else {
        panic!("dot bind");
    };
    let Ok(dot_addr) = dot_listener.local_addr() else {
        panic!("dot addr");
    };
    let acc_dot = acceptor.clone();
    let resp_dot = resp.clone();
    let dot_task = tokio::spawn(async move {
        let Ok((sock, _)) = dot_listener.accept().await else {
            return;
        };
        let Ok(mut tls) = acc_dot.accept(sock).await else {
            return;
        };
        let mut len_b = [0u8; 2];
        if tls.read_exact(&mut len_b).await.is_err() {
            return;
        }
        let mut qbuf = vec![0u8; u16::from_be_bytes(len_b) as usize];
        let _ = tls.read_exact(&mut qbuf).await;
        let _ = tls.write_all(&(resp_dot.len() as u16).to_be_bytes()).await;
        let _ = tls.write_all(&resp_dot).await;
        let _ = tls.shutdown().await;
    });
    let got_dot = resolve_dns_dot(
        dot_addr,
        "localhost",
        &query,
        &tls_profile,
        Duration::from_secs(2),
        &crate::socket::NoopProtector,
    )
    .await;
    assert_eq!(got_dot.ok(), Some(resp.clone()));
    let _ = dot_task.await;

    // DoH over loopback TLS stream + invalid header rejection.
    let (client_io, server_io) = tokio::io::duplex(4096);
    let resp_doh = resp.clone();
    let doh_task = tokio::spawn(async move {
        let Ok(mut tls) = acceptor.accept(server_io).await else {
            return;
        };
        let mut req_buf = [0u8; 1024];
        let _ = tls.read(&mut req_buf).await;
        let hdr = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n",
            resp_doh.len()
        );
        let _ = tls.write_all(hdr.as_bytes()).await;
        let _ = tls.write_all(&resp_doh).await;
        let _ = tls.shutdown().await;
    });
    assert!(matches!(
        resolve_dns_doh_over_stream(
            tokio::io::duplex(64).0,
            "bad host",
            "/dns-query",
            &query,
            &tls_profile,
            Duration::from_secs(1),
        )
        .await,
        Err(TransportError::InvalidConfig(_))
    ));
    let got_doh = resolve_dns_doh_over_stream(
        client_io,
        "localhost",
        "/dns-query",
        &query,
        &tls_profile,
        Duration::from_secs(2),
    )
    .await;
    assert_eq!(got_doh.ok(), Some(resp));
    let _ = doh_task.await;
}

#[tokio::test]
async fn dns_cache_stale_while_revalidate_and_doh_keepalive_pool() {
    let query = build_dns_query(0x2233, "video.example", 1).unwrap_or_default();
    let resp = build_a_response(
        0x2233,
        "video.example",
        &[Ipv4Addr::new(93, 184, 216, 34)],
        10,
    );

    let cache = IsolatedDnsCache::with_limits(8, 4096);
    let key = DnsCacheKey::new(1, 1, "video.example", 1);
    cache.insert(key.clone(), resp.clone(), 0, 1_000);
    assert_eq!(cache.get_with_stale(&key, 1_000, 0xaaaa, 60_000), None);

    cache.insert(key.clone(), resp.clone(), 10, 1_000);
    let fresh = cache.get_with_stale(&key, 5_000, 0xaaaa, 60_000);
    assert_eq!(fresh.as_ref().map(|(_, s)| *s), Some(false));
    assert_eq!(
        fresh.as_ref().map(|(b, _)| &b[..2]),
        Some(&[0xaa, 0xaa][..])
    );

    // After TTL expiry (11s) but within 60s stale window, stale hit returns immediately.
    let stale = cache.get_with_stale(&key, 15_000, 0xbbbb, 60_000);
    assert_eq!(stale.as_ref().map(|(_, s)| *s), Some(true));
    assert_eq!(
        stale.as_ref().map(|(b, _)| &b[..2]),
        Some(&[0xbb, 0xbb][..])
    );

    // Past stale window, entry is purged and returns None.
    assert_eq!(cache.get_with_stale(&key, 72_000, 0xcccc, 60_000), None);
    assert_eq!(cache.len(), 0);

    // Keep-alive exchange serves two sequential DoH requests on the exact same stream.
    let (mut client, mut server) = tokio::io::duplex(4096);
    let resp_c = resp.clone();
    let srv = tokio::spawn(async move {
        for req_idx in 0..2 {
            let mut hdr_buf = Vec::new();
            let mut b = [0u8; 1];
            loop {
                let n = server.read(&mut b).await.unwrap_or(0);
                assert!(n > 0);
                hdr_buf.push(b[0]);
                if hdr_buf.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            let hdr_str = String::from_utf8_lossy(&hdr_buf);
            assert!(hdr_str.contains("Connection: keep-alive"));
            let cl = hdr_str
                .lines()
                .find_map(|l| l.strip_prefix("Content-Length: "))
                .and_then(|v| v.trim().parse::<usize>().ok())
                .unwrap_or(0);
            let mut qbuf = vec![0u8; cl];
            let _ = server.read_exact(&mut qbuf).await;
            let mut reply = resp_c.clone();
            reply[0..2].copy_from_slice(&qbuf[0..2]);
            let out_hdr = if req_idx == 0 {
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n",
                    reply.len()
                )
            } else {
                // Second response uses chunked transfer encoding + Connection: close.
                "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                    .to_string()
            };
            let _ = server.write_all(out_hdr.as_bytes()).await;
            if req_idx == 0 {
                let _ = server.write_all(&reply).await;
            } else {
                let chunk_hdr = format!("{:x}\r\n", reply.len());
                let _ = server.write_all(chunk_hdr.as_bytes()).await;
                let _ = server.write_all(&reply).await;
                let _ = server.write_all(b"\r\n0\r\n\r\n").await;
            }
        }
    });

    let (w1, keep1) = exchange_keepalive_doh_over_stream(
        &mut client,
        "dns.example",
        "/dns-query",
        &query,
        Duration::from_secs(2),
    )
    .await
    .unwrap_or_else(|e| panic!("first keep-alive DoH failed: {e}"));
    assert_eq!(w1, resp);
    assert!(keep1);

    let q2 = build_dns_query(0x4455, "video.example", 1).unwrap_or_default();
    let (w2, keep2) = exchange_keepalive_doh_over_stream(
        &mut client,
        "dns.example",
        "/dns-query",
        &q2,
        Duration::from_secs(2),
    )
    .await
    .unwrap_or_else(|e| panic!("second keep-alive DoH failed: {e}"));
    assert_eq!(&w2[..2], &[0x44, 0x55]);
    assert!(!keep2);
    let _ = srv.await;
}
