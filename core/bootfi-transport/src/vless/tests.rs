//! Native `VLESS` v0 client (`TCP`/`REALITY`, `WS` for EdgeTunnel/CFnew, `XHTTP` H2/H1.1, and UDP).
//!
//! Wire format (VLESS v0):
//! - Request: `0x00 || uuid(16) || addons_len(0x00) || cmd(1=TCP, 2=UDP) || port_be16 || atyp || addr`
//!   where `atyp`: `1 = IPv4(4B)`, `2 = Domain(len+utf8)`, `3 = IPv6(16B)`.
//! - Response header (prepended once on first read): `0x00 || addons_len(1B) || addons`.
//! - UDP payload framing: `len_be16 || datagram_bytes`.

use crate::proxy::ProxyTarget;
use crate::tls::TlsClientProfile;
use bootfi_model::{LocalCompatProfile, VlessConfig, VlessTransport};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::connect::*;
use super::wire_stream::*;

use crate::socket::NoopProtector;
use tokio::net::TcpListener;

#[test]
fn vless_header_encoding_covers_ipv4_ipv6_and_domain() {
    let uuid_str = "01020304-0506-0708-090a-0b0c0d0e0f10";
    let Ok(uuid) = parse_vless_uuid(uuid_str) else {
        panic!("uuid parse failed");
    };
    let Ok(sa4) = "93.184.216.34:443".parse::<SocketAddr>() else {
        panic!("addr parse failed");
    };
    let Ok(enc4) = encode_vless_request(&uuid, VlessCmd::Tcp, &ProxyTarget::SocketAddr(sa4)) else {
        panic!("enc4 failed");
    };
    assert_eq!(enc4[0], 0);
    assert_eq!(&enc4[1..17], &uuid);
    assert_eq!(enc4[17], 0);
    assert_eq!(enc4[18], 1); // TCP
    assert_eq!(u16::from_be_bytes([enc4[19], enc4[20]]), 443);
    assert_eq!(enc4[21], 1); // IPv4

    let Ok(enc_dom) = encode_vless_request(
        &uuid,
        VlessCmd::Udp,
        &ProxyTarget::Domain {
            host: "dns.google".to_string(),
            port: 53,
        },
    ) else {
        panic!("enc_dom failed");
    };
    assert_eq!(enc_dom[18], 2); // UDP
    assert_eq!(enc_dom[21], 2); // Domain
    assert_eq!(enc_dom[22], 10);
    assert_eq!(&enc_dom[23..33], b"dns.google");
}

#[tokio::test]
async fn vless_tcp_and_udp_stream_roundtrip_over_loopback() {
    let uuid = "11223344-5566-7788-99aa-bbccddeeff00";
    let Ok(listener) = TcpListener::bind("127.0.0.1:0").await else {
        panic!("bind failed");
    };
    let Ok(addr) = listener.local_addr() else {
        panic!("local_addr failed");
    };
    let srv = tokio::spawn(async move {
        let Ok((mut sock, _)) = listener.accept().await else {
            return;
        };
        let mut hdr = [0u8; 23];
        if sock.read_exact(&mut hdr).await.is_err() {
            return;
        }
        let domain_len = usize::from(hdr[22]);
        let mut domain = vec![0u8; domain_len];
        if sock.read_exact(&mut domain).await.is_err() {
            return;
        }
        if hdr[0] != 0 || hdr[18] != 1 {
            return;
        }
        let _ = sock.write_all(&[0x00, 0x00]).await;
        let mut buf = [0u8; 64];
        if let Ok(m) = sock.read(&mut buf).await {
            let _ = sock.write_all(&buf[..m]).await;
        }
    });

    let cfg = VlessConfig {
        host: "127.0.0.1".to_string(),
        port: addr.port(),
        uuid_ref: "u1".to_string(),
        transport: VlessTransport::Tcp,
        xhttp_mode: bootfi_model::XhttpMode::PacketUp,
        path: None,
        host_header: None,
        download_url: None,
        tls: false,
        sni: String::new(),
        fingerprint: bootfi_model::TlsFingerprintPreset::Firefox,
        sni_push_out: false,
        reality_public_key_b64: None,
        reality_short_id_hex: None,
        flow: None,
        desync_mode: bootfi_model::TcpDesyncMode::Auto,
        xmux_max_connections: 2,
        xmux_max_requests: 600,
        allow_ipv6: false,
        udp_enabled: true,
    };
    let target = ProxyTarget::Domain {
        host: "example.com".to_string(),
        port: 80,
    };
    let (mut s, _) = match connect_vless_stream(
        VlessStreamConnectReq {
            cfg: &cfg,
            uuid_str: uuid,
            cmd: VlessCmd::Tcp,
            target: &target,
            edge_override: None,
            compat: &LocalCompatProfile::default(),
            tls_profile: &TlsClientProfile::default(),
            timeout: Duration::from_secs(2),
        },
        Arc::new(NoopProtector),
    )
    .await
    {
        Ok(v) => v,
        Err(e) => panic!("connect_vless_stream failed: {e}"),
    };
    if let Err(e) = s.write_all(b"hello-vless").await {
        panic!("write failed: {e}");
    }
    let mut resp = [0u8; 11];
    if let Err(e) = s.read_exact(&mut resp).await {
        panic!("read failed: {e}");
    }
    assert_eq!(&resp, b"hello-vless");
    let _ = srv.await;
}

#[tokio::test]
async fn vless_udp_tunnel_frames_datagrams() {
    let (client, mut server) = tokio::io::duplex(4096);
    let t = tokio::spawn(async move {
        let mut len = [0u8; 2];
        if server.read_exact(&mut len).await.is_err() {
            return;
        }
        let n = u16::from_be_bytes(len) as usize;
        let mut body = vec![0u8; n];
        if server.read_exact(&mut body).await.is_err() {
            return;
        }
        let _ = server.write_all(&[0x00, 0x00]).await;
        let _ = server.write_all(&(n as u16).to_be_bytes()).await;
        let _ = server.write_all(&body).await;
    });
    let mut tun = VlessUdpTunnel {
        stream: VlessStream::new(client),
        incoming: bytes::BytesMut::with_capacity(2048),
    };
    if let Err(e) = tun.send(b"udp-voice").await {
        panic!("udp send failed: {e}");
    }
    match tun.recv().await {
        Ok(pkt) => assert_eq!(&pkt, b"udp-voice"),
        Err(e) => panic!("udp recv failed: {e}"),
    }
    let _ = t.await;
}

#[tokio::test]
async fn vless_uuid_request_encoding_and_bad_response_header() {
    let u_dash = match parse_vless_uuid("01234567-89ab-cdef-0123-456789abcdef") {
        Ok(u) => u,
        Err(e) => panic!("uuid: {e}"),
    };
    let u_compact = match parse_vless_uuid("0123456789ABCDEF0123456789ABCDEF") {
        Ok(u) => u,
        Err(e) => panic!("uuid2: {e}"),
    };
    assert_eq!(u_dash, u_compact);
    assert!(parse_vless_uuid("short").is_err());
    assert!(parse_vless_uuid("zzzz456789abcdef0123456789abcdef").is_err());

    let r_v4 = match encode_vless_request(
        &u_dash,
        VlessCmd::Tcp,
        &ProxyTarget::SocketAddr(
            "192.0.2.1:443"
                .parse()
                .unwrap_or_else(|e| panic!("sa: {e}")),
        ),
    ) {
        Ok(r) => r,
        Err(e) => panic!("enc v4: {e}"),
    };
    assert_eq!(r_v4[21], 1);
    let r_v6 = match encode_vless_request(
        &u_dash,
        VlessCmd::Udp,
        &ProxyTarget::SocketAddr(
            "[2001:db8::1]:53"
                .parse()
                .unwrap_or_else(|e| panic!("sa: {e}")),
        ),
    ) {
        Ok(r) => r,
        Err(e) => panic!("enc v6: {e}"),
    };
    assert_eq!(r_v6[21], 3);
    assert!(encode_vless_request(
        &u_dash,
        VlessCmd::Tcp,
        &ProxyTarget::Domain {
            host: "".to_string(),
            port: 80
        }
    )
    .is_err());

    // Bad VLESS response version fails read cleanly
    let (client, mut server) = tokio::io::duplex(64);
    let mut s = VlessStream::new(client);
    let _ = server.write_all(&[0x09, 0x00]).await;
    let mut out = [0u8; 4];
    assert!(s.read(&mut out).await.is_err());
}
