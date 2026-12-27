//! AdGuard TrustTunnel client (HTTP/3 & HTTP/2 `CONNECT` + UDP-over-HTTP with `Auto` H3→H2 fallback).

use crate::proxy::ProxyTarget;
use crate::tls::TlsClientProfile;
use bootfi_model::{TrustTunnelConfig, TrustTunnelProtocol};
use bytes::{Buf, Bytes};
use std::net::SocketAddr;
use std::time::Duration;

use super::connect::*;
use super::stream::*;

use tokio::net::TcpListener;

#[test]
fn trusttunnel_basic_auth_and_authority_formatting() {
    assert_eq!(
        basic_auth_header(Some("alice"), Some("secret")).as_deref(),
        Some("Basic YWxpY2U6c2VjcmV0")
    );
    assert_eq!(basic_auth_header(None, Some("secret")), None);
    let Ok(v6) = "[2001:db8::1]:443".parse::<SocketAddr>() else {
        panic!("v6 parse");
    };
    assert_eq!(
        format_authority(&ProxyTarget::SocketAddr(v6)),
        "[2001:db8::1]:443"
    );
}

#[tokio::test]
async fn trusttunnel_h2_connect_echoes_over_loopback() {
    let Ok(listener) = TcpListener::bind("127.0.0.1:0").await else {
        panic!("bind");
    };
    let Ok(addr) = listener.local_addr() else {
        panic!("addr");
    };
    let srv = tokio::spawn(async move {
        let Ok((sock, _)) = listener.accept().await else {
            return;
        };
        let Ok(mut conn) = h2::server::handshake(sock).await else {
            return;
        };
        while let Some(res) = conn.accept().await {
            let Ok((req, mut respond)) = res else {
                break;
            };
            tokio::spawn(async move {
                if req.method() != http::Method::CONNECT {
                    return;
                }
                let Ok(resp) = http::Response::builder().status(200).body(()) else {
                    return;
                };
                let Ok(mut send) = respond.send_response(resp, false) else {
                    return;
                };
                let mut body = req.into_body();
                while let Some(Ok(chunk)) = body.data().await {
                    let len = chunk.len();
                    let _ = body.flow_control().release_capacity(len);
                    let _ = send.send_data(chunk, false);
                }
                let _ = send.send_data(Bytes::new(), true);
            });
        }
    });

    let Ok(tcp) = tokio::net::TcpStream::connect(addr).await else {
        panic!("connect");
    };
    let Ok((mut send_req, conn)) = h2::client::handshake(tcp).await else {
        panic!("h2 hs");
    };
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let Ok(req) = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri("example.com:443")
        .body(())
    else {
        panic!("req");
    };
    let Ok((resp_fut, mut send_s)) = send_req.send_request(req, false) else {
        panic!("send");
    };
    let Ok(resp) = resp_fut.await else {
        panic!("resp");
    };
    assert_eq!(resp.status().as_u16(), 200);
    let _ = send_s.send_data(Bytes::from_static(b"tt-h2-ok"), true);
    let mut body = resp.into_body();
    let Some(Ok(got)) = body.data().await else {
        panic!("body");
    };
    assert_eq!(got.as_ref(), b"tt-h2-ok");
    // Verify Buf trait stays used cleanly.
    let mut g = got;
    assert_eq!(g.remaining(), 8);
    g.advance(8);
    drop(body);
    drop(send_s);
    drop(send_req);
    let _ = tokio::time::timeout(Duration::from_secs(2), srv).await;
}

#[tokio::test]
async fn trusttunnel_auth_header_tls_h2_connect_echo_and_error_status() {
    assert_eq!(basic_auth_header(None, Some("p")), None);
    assert_eq!(basic_auth_header(Some("  "), Some("p")), None);
    let hdr = basic_auth_header(Some("alice"), Some("secret"));
    assert_eq!(hdr.as_deref(), Some("Basic YWxpY2U6c2VjcmV0"));

    let Ok((cert_pem, server_config)) = crate::hysteria2::tests::build_loopback_tls_fixture(true)
    else {
        panic!("cert");
    };
    let Ok(listener) = TcpListener::bind("127.0.0.1:0").await else {
        panic!("bind");
    };
    let Ok(addr) = listener.local_addr() else {
        panic!("addr");
    };
    let acceptor = tokio_rustls::TlsAcceptor::from(server_config);
    let srv = tokio::spawn(async move {
        for idx in 0..2 {
            let Ok((sock, _)) = listener.accept().await else {
                break;
            };
            let acc = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls_sock) = acc.accept(sock).await else {
                    return;
                };
                let Ok(mut conn) = h2::server::handshake(tls_sock).await else {
                    return;
                };
                while let Some(Ok((req, mut respond))) = conn.accept().await {
                    tokio::spawn(async move {
                        let status = if idx == 0 { 200 } else { 407 };
                        let Ok(resp) = http::Response::builder().status(status).body(()) else {
                            return;
                        };
                        let Ok(mut send) = respond.send_response(resp, status != 200) else {
                            return;
                        };
                        if status == 200 {
                            let mut body = req.into_body();
                            while let Some(Ok(chunk)) = body.data().await {
                                let len = chunk.len();
                                let _ = body.flow_control().release_capacity(len);
                                let _ = send.send_data(chunk, false);
                            }
                            let _ = send.send_data(Bytes::new(), true);
                        }
                    });
                }
            });
        }
    });

    let mut tls_profile = TlsClientProfile::default();
    tls_profile.extra_roots_pem.push(cert_pem);
    tls_profile.alpn_h2 = true;
    let cfg = TrustTunnelConfig {
        host: "127.0.0.1".to_string(),
        port: addr.port(),
        sni: "localhost".to_string(),
        username: Some("alice".to_string()),
        password_ref: Some("pw".to_string()),
        protocol: TrustTunnelProtocol::Http2,
        allow_ipv6: false,
        udp_enabled: false,
    };
    let target = ProxyTarget::Domain {
        host: "example.org".to_string(),
        port: 443,
    };
    let mut st = match connect_trusttunnel(
        &cfg,
        Some("secret"),
        &target,
        &tls_profile,
        Duration::from_secs(2),
        &crate::socket::NoopProtector,
    )
    .await
    {
        Ok(s) => s,
        Err(e) => panic!("connect_trusttunnel failed: {e}"),
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    if let Err(e) = st.write_all(b"hello-tt").await {
        panic!("write: {e}");
    }
    if let Err(e) = st.flush().await {
        panic!("flush: {e}");
    }
    let mut buf = [0u8; 8];
    if let Err(e) = st.read_exact(&mut buf).await {
        panic!("read: {e}");
    }
    assert_eq!(&buf, b"hello-tt");
    let _ = st.shutdown().await;
    drop(st);

    // Second connection returns HTTP 407 -> error
    let err = connect_trusttunnel(
        &cfg,
        Some("wrong"),
        &target,
        &tls_profile,
        Duration::from_secs(2),
        &crate::socket::NoopProtector,
    )
    .await;
    assert!(err.is_err());

    let _ = tokio::time::timeout(Duration::from_secs(2), srv).await;
}
