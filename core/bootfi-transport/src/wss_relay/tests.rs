use crate::error::TransportError;
use crate::tls::TlsClientProfile;
use bootfi_model::{LocalCompatProfile, TcpDesyncMode, WssRelayConfig};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::connect::*;
use super::url_frame::*;

use crate::socket::NoopProtector;
use tokio::net::TcpListener;

#[test]
fn parse_wss_relay_url_supports_wss_https_and_paths() {
    let p1 = parse_wss_relay_url("wss://my-relay.a.run.app").ok();
    assert_eq!(
        p1,
        Some(ParsedWssRelayUrl {
            host: "my-relay.a.run.app".to_string(),
            port: 443,
            base_path: "/tunnel".to_string(),
            base_query: None,
            use_tls: true,
        })
    );
    let p2 = parse_wss_relay_url("https://relay.example.com:8443/ws").ok();
    assert_eq!(
        p2,
        Some(ParsedWssRelayUrl {
            host: "relay.example.com".to_string(),
            port: 8443,
            base_path: "/ws".to_string(),
            base_query: None,
            use_tls: true,
        })
    );
    let p3 = parse_wss_relay_url("wss://edge.example.com/?proxyip=198.51.100.7:443").ok();
    assert_eq!(
        p3,
        Some(ParsedWssRelayUrl {
            host: "edge.example.com".to_string(),
            port: 443,
            base_path: "/tunnel".to_string(),
            base_query: Some("proxyip=198.51.100.7:443".to_string()),
            use_tls: true,
        })
    );
    assert_eq!(
        build_wss_tunnel_request_path_with_query(
            "/tunnel",
            Some("proxyip=198.51.100.7:443"),
            "example.com",
            443,
        ),
        "/tunnel?proxyip=198.51.100.7:443&dst=example.com&port=443"
    );
    assert!(parse_wss_relay_url("ftp://bad").is_err());
}

#[tokio::test]
async fn ws_tunnel_stream_masks_client_frames_enforces_auth_and_echoes_binary(
) -> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();

    let server = tokio::spawn(async move {
        for idx in 0..2 {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let mut req_buf = [0u8; 1024];
            let n = sock.read(&mut req_buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&req_buf[..n]);
            if idx == 0 {
                // First connection: wrong/missing token -> 401
                assert!(!req.contains("Bearer secret-123"));
                let _ = sock
                    .write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n")
                    .await;
                continue;
            }
            assert!(req.contains("GET /tunnel?dst=api.openai.com&port=443 HTTP/1.1"));
            assert!(req.contains("Authorization: Bearer secret-123"));
            let ws_key = req
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.trim()
                        .eq_ignore_ascii_case("sec-websocket-key")
                        .then(|| v.trim())
                })
                .unwrap_or("");
            let accept = crate::telegram_ws::compute_ws_accept_key(ws_key);
            let ok_resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            let _ = sock.write_all(ok_resp.as_bytes()).await;

            // Read masked client binary frame and verify mask bit is set.
            let mut frame = vec![0u8; 256];
            let fn_len = sock.read(&mut frame).await.unwrap_or(0);
            assert!(fn_len >= 6);
            assert_eq!(frame[0], 0x82); // FIN + Binary
            assert_ne!(frame[1] & 0x80, 0); // MASK=1 required by RFC 6455
            let plen = (frame[1] & 0x7f) as usize;
            let mask = &frame[2..6];
            let mut payload = frame[6..6 + plen].to_vec();
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= mask[i & 3];
            }
            assert_eq!(payload, b"hello-relay");

            // Send Ping then unmasked Binary reply.
            let _ = sock.write_all(&[0x89, 0x02, b'p', b'1']).await;
            let mut reply = vec![0x82, payload.len() as u8];
            reply.extend_from_slice(&payload);
            let _ = sock.write_all(&reply).await;
        }
    });

    let cfg = WssRelayConfig {
        url: format!("ws://127.0.0.1:{port}/tunnel"),
        backup_urls: Vec::new(),
        sni_override: None,
        auth_token_ref: None,
        desync_mode: TcpDesyncMode::Auto,
        allow_ipv6: false,
    };
    let protector = NoopProtector;

    let err = connect_wss_tcp_relay(
        WssRelayConnectReq {
            cfg: &cfg,
            target_host: "api.openai.com",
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
        &protector,
    )
    .await;
    assert!(matches!(err, Err(TransportError::Auth(_))));

    let mut ws = connect_wss_tcp_relay(
        WssRelayConnectReq {
            cfg: &cfg,
            target_host: "api.openai.com",
            target_port: 443,
            auth_token: Some("secret-123"),
            tls_profile: &TlsClientProfile::default(),
            compat: &LocalCompatProfile::default(),
            edge_override: None,
            outer_desync_override: None,
            allow_cf_edge_discovery: true,
            allow_outer_desync_cascade: false,
            timeout: Duration::from_secs(2),
        },
        &protector,
    )
    .await?;

    ws.write_all(b"hello-relay").await?;
    ws.flush().await?;
    let mut echoed = [0u8; 32];
    let n = ws.read(&mut echoed).await?;
    assert_eq!(&echoed[..n], b"hello-relay");

    let _ = server.await;
    Ok(())
}

#[tokio::test]
async fn ws_tunnel_rejects_101_without_valid_sec_websocket_accept(
) -> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let server = tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut req_buf = [0u8; 1024];
            let _ = sock.read(&mut req_buf).await;
            let _ = sock
                .write_all(
                    b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: FORGED_INVALID_ACCEPT\r\n\r\n",
                )
                .await;
        }
    });
    let cfg = WssRelayConfig {
        url: format!("ws://127.0.0.1:{port}/tunnel"),
        backup_urls: Vec::new(),
        sni_override: None,
        auth_token_ref: None,
        desync_mode: TcpDesyncMode::Auto,
        allow_ipv6: false,
    };
    let err = connect_wss_tcp_relay(
        WssRelayConnectReq {
            cfg: &cfg,
            target_host: "api.openai.com",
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
        &NoopProtector,
    )
    .await;
    assert!(matches!(err, Err(TransportError::Protocol(_))));
    let _ = server.await;
    Ok(())
}

#[tokio::test]
async fn resolve_relay_addrs_rejects_private_ip_from_system_dns() {
    let res = resolve_relay_addrs(
        "localhost",
        443,
        true,
        Duration::from_secs(1),
        &NoopProtector,
    )
    .await;
    assert!(matches!(res, Err(TransportError::InvalidConfig(_))));
}

#[test]
fn iter3_parse_wss_relay_url_preserves_query_without_slash() {
    let Ok(parsed) = parse_wss_relay_url("wss://relay.example.com?token=1") else {
        panic!("expected valid wss URL with query and no slash");
    };
    assert_eq!(parsed.host, "relay.example.com");
    assert_eq!(parsed.port, 443);
    assert_eq!(parsed.base_path, "/tunnel");
    assert_eq!(parsed.base_query.as_deref(), Some("token=1"));
    let path = build_wss_tunnel_request_path_with_query(
        &parsed.base_path,
        parsed.base_query.as_deref(),
        "example.org",
        443,
    );
    assert!(path.starts_with("/tunnel?token=1&"));
}

#[test]
fn wss_url_authority_query_and_frame_codec_edge_cases() {
    assert!(parse_wss_relay_url("http://remote.example/ws").is_err());
    assert!(parse_wss_relay_url("ws://remote.example/ws").is_err());
    assert!(parse_wss_relay_url("ws://127.0.0.1:8080/ws").is_ok());
    assert!(parse_wss_relay_url("wss://[::1]:9443/custom").is_ok());
    assert!(parse_authority("[::1]:notaport", 443).is_err());
    assert!(parse_authority("", 443).is_err());
    assert_eq!(encode_query_component("a b/c?d=e"), "a%20b%2Fc%3Fd%3De");

    // Masked client frame roundtrip for short, 16-bit extended (126..=65535), and 0-byte frames.
    for (opcode, payload) in [
        (0x02u8, vec![0xab; 5]),
        (0x02u8, vec![0xcd; 200]),
        (0x0Au8, Vec::new()),
        (0x08u8, vec![0x03, 0xe8]),
    ] {
        let encoded = encode_ws_client_frame(opcode, &payload);
        assert_eq!(encoded[0], 0x80 | opcode);
        assert_ne!(encoded[1] & 0x80, 0);
    }

    // Server frame decoder: incomplete, short, 16-bit extended, and truncated.
    assert!(matches!(
        try_decode_ws_server_frame(&[0x82]),
        DecodeFrameResult::NeedMore
    ));
    let mut s_short = vec![0x82, 3, b'a', b'b', b'c'];
    match try_decode_ws_server_frame(&s_short) {
        DecodeFrameResult::Payload {
            opcode,
            data,
            consumed,
        } => {
            assert_eq!(opcode, 0x02);
            assert_eq!(data, b"abc");
            assert_eq!(consumed, s_short.len());
        }
        _ => panic!("expected Payload for s_short"),
    }
    let mut s_ext = vec![0x82, 126, 0x01, 0x00];
    s_ext.extend(vec![0x5a; 256]);
    assert!(matches!(
        try_decode_ws_server_frame(&s_ext),
        DecodeFrameResult::Payload {
            opcode: 0x02,
            data,
            consumed: 260,
        } if data.len() == 256
    ));
    s_short.truncate(3);
    assert!(matches!(
        try_decode_ws_server_frame(&s_short),
        DecodeFrameResult::NeedMore
    ));
}
