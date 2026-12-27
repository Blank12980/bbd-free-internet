//! Pure-Rust RFC 5389 / 5766 / 8656 TURN client (`UDP`, `TCP`, and `TLS`/`turns://`).
//!
//! Security invariants:
//! - Uses `VpnService`-protected sockets (`protect(fd)` strictly before `bind()`/`connect()`).
//! - Long-term credential digest auth via `HMAC-SHA1` (`MESSAGE-INTEGRITY`) over
//!   `MD5(username:realm:password)` (pure-Rust RFC 1321 MD5 helper, zero extra crate).
//! - Rejects private/LAN peer addresses unless loopback in unit tests.

use crate::error::TransportError;
use bootfi_model::{TurnRelayConfig, TurnTransport};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::net::UdpSocket;

use super::client::*;
use super::stun_wire::*;

use crate::socket::NoopProtector;

#[test]
fn md5_vector_and_channel_data_roundtrip() {
    // RFC 1321 test vector: MD5("abc") = 900150983cd24fb0d6963f7d28e17f72
    assert_eq!(
        hex::encode(md5_digest(b"abc")),
        "900150983cd24fb0d6963f7d28e17f72"
    );
    let cd = encode_channel_data(0x4000, b"wg-pkt");
    let Some((ch, payload)) = decode_channel_data(&cd) else {
        panic!("channel data decode failed");
    };
    assert_eq!(ch, 0x4000);
    assert_eq!(payload, b"wg-pkt");
}

#[tokio::test]
async fn turn_udp_allocate_challenge_bind_and_channel_echo_loopback() {
    let Ok(srv) = UdpSocket::bind("127.0.0.1:0").await else {
        panic!("bind");
    };
    let Ok(srv_addr) = srv.local_addr() else {
        panic!("addr");
    };
    let key = md5_turn_long_term_key("user1", "bootfi.test", "secret1");
    let srv_task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        let mut seen_auth = false;
        loop {
            let Ok((n, from)) = srv.recv_from(&mut buf).await else {
                return;
            };
            if let Some((ch, data)) = decode_channel_data(&buf[..n]) {
                let echo = encode_channel_data(ch, data);
                let _ = srv.send_to(&echo, from).await;
                return;
            }
            let Some(msg) = parse_stun_message(&buf[..n]) else {
                continue;
            };
            let reply = match msg.msg_type {
                MSG_ALLOCATE_REQ if !seen_auth => {
                    seen_auth = true;
                    build_stun_message(
                        MSG_ALLOCATE_ERR,
                        &msg.tx_id,
                        &[
                            (ATTR_ERROR_CODE, vec![0, 0, 4, 1]),
                            (ATTR_REALM, b"bootfi.test".to_vec()),
                            (ATTR_NONCE, b"nonce123".to_vec()),
                        ],
                        None,
                    )
                }
                MSG_ALLOCATE_REQ => {
                    let Ok(relayed) = "198.51.100.9:49152".parse::<SocketAddr>() else {
                        return;
                    };
                    build_stun_message(
                        MSG_ALLOCATE_OK,
                        &msg.tx_id,
                        &[(
                            ATTR_XOR_RELAYED_ADDRESS,
                            encode_xor_addr(relayed, &msg.tx_id),
                        )],
                        Some(&key),
                    )
                }
                MSG_CREATE_PERM_REQ => build_stun_message(0x0108, &msg.tx_id, &[], Some(&key)),
                MSG_CHANNEL_BIND_REQ => build_stun_message(0x0109, &msg.tx_id, &[], Some(&key)),
                _ => continue,
            };
            let _ = srv.send_to(&reply, from).await;
        }
    });

    let cfg = TurnRelayConfig {
        host: "127.0.0.1".to_string(),
        port: srv_addr.port(),
        transport: TurnTransport::Udp,
        sni: String::new(),
        username: "user1".to_string(),
        password_ref: "turn_pw".to_string(),
        peer_addr: "203.0.113.42:51820".to_string(),
        allow_ipv6: false,
    };
    let Ok(peer) = "203.0.113.42:51820".parse::<SocketAddr>() else {
        panic!("peer parse");
    };
    let alloc = match allocate_turn_udp(
        &cfg,
        "secret1",
        peer,
        Duration::from_secs(2),
        &NoopProtector,
    )
    .await
    {
        Ok(a) => a,
        Err(e) => panic!("allocate_turn_udp failed: {e}"),
    };
    assert_eq!(alloc.relayed_addr.to_string(), "198.51.100.9:49152");
    if let Err(e) = alloc.send_channel(b"turn-wg-echo").await {
        panic!("send_channel failed: {e}");
    }
    match alloc.recv_channel(Duration::from_secs(2)).await {
        Ok(data) => assert_eq!(&data, b"turn-wg-echo"),
        Err(e) => panic!("recv_channel failed: {e}"),
    }
    let _ = srv_task.await;
}

#[test]
fn turn_verify_stun_reply_rejects_tampered_integrity_and_bad_tx() {
    let key = md5_turn_long_term_key("u", "r", "p");
    let tx = [1u8; 12];
    let mut msg = build_stun_message(MSG_ALLOCATE_OK, &tx, &[], Some(&key));
    assert!(verify_stun_reply(&msg, &tx, MSG_ALLOCATE_OK, Some(&key)).is_ok());
    assert!(verify_stun_reply(&msg, &[2u8; 12], MSG_ALLOCATE_OK, Some(&key)).is_err());
    let last = msg.len() - 1;
    msg[last] ^= 0x01;
    assert!(matches!(
        verify_stun_reply(&msg, &tx, MSG_ALLOCATE_OK, Some(&key)),
        Err(TransportError::Auth(_))
    ));
}

#[test]
fn iter2_parse_stun_message_stops_at_message_integrity() {
    let key = md5_turn_long_term_key("u", "r", "p");
    let tx = [9u8; 12];
    let mut msg = build_stun_message(MSG_ALLOCATE_OK, &tx, &[], Some(&key));
    // Append a spoofed XOR-RELAYED-ADDRESS attribute AFTER MESSAGE-INTEGRITY.
    let mut spoof = [0u8; 8];
    spoof[1] = 0x01; // IPv4
    let port = 12345u16 ^ (STUN_MAGIC_COOKIE >> 16) as u16;
    spoof[2..4].copy_from_slice(&port.to_be_bytes());
    let ip = u32::from_be_bytes([203, 0, 113, 99]) ^ STUN_MAGIC_COOKIE;
    spoof[4..8].copy_from_slice(&ip.to_be_bytes());
    push_attr(&mut msg, ATTR_XOR_RELAYED_ADDRESS, &spoof);
    let body_len = (msg.len() - 20) as u16;
    msg[2..4].copy_from_slice(&body_len.to_be_bytes());

    let Some(parsed) = parse_stun_message(&msg) else {
        panic!("parse_stun_message returned None");
    };
    assert!(parsed.relayed_addr.is_none());
}
