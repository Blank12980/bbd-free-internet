//! Opt-in non-root encrypted DNS tunnel transport (`dnstt` / `XDNS` pattern).
//!
//! Security & clean-DNS invariants:
//! - Strictly separated from BootFI's clean-DNS resolver (v1.0.2 policy unchanged).
//! - Zero raw IP-spoofing (works on standard non-root Android sockets via DoH, DoT, or UDP).
//! - End-to-end authenticated encryption per tunnel session: ephemeral X25519 DH with the pinned
//!   `server_pubkey_hex` -> SHA-256 directional keys -> `ChaCha20-Poly1305` AEAD per frame.
//! - RFC 4648 lowercase unpadded base32 labels strictly capped at `<= 63` bytes and total QNAME
//!   capped at `<= 253` bytes.

use crate::error::TransportError;
use crate::tls::TlsClientProfile;
use bootfi_model::{DnsTunnelConfig, DnsTunnelTransport, LocalCompatProfile};
use boringtun::x25519::{PublicKey, StaticSecret};
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::arq::*;
use super::codec_wire::*;
use super::connect::*;

use crate::socket::NoopProtector;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;

fn build_txt_answer(query: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut resp = Vec::with_capacity(query.len() + 64);
    resp.extend_from_slice(&query[..2]); // tx id
    resp.extend_from_slice(&[0x81, 0x80]); // standard response NOERROR
    resp.extend_from_slice(&[0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]);
    resp.extend_from_slice(&query[12..]); // echo question
    resp.extend_from_slice(&[0xc0, 0x0c]); // ptr to qname
    resp.extend_from_slice(&16u16.to_be_bytes()); // TXT
    resp.extend_from_slice(&1u16.to_be_bytes()); // IN
    resp.extend_from_slice(&0u32.to_be_bytes()); // TTL 0
    let b32 = base32_encode_lower(payload);
    let chunks: Vec<&[u8]> = b32.as_bytes().chunks(255).collect();
    let rdlen: usize = chunks.iter().map(|c| 1 + c.len()).sum();
    resp.extend_from_slice(&(rdlen as u16).to_be_bytes());
    for c in chunks {
        resp.push(c.len() as u8);
        resp.extend_from_slice(c);
    }
    resp
}

fn decode_query_labels_raw(query: &[u8], zone: &str) -> Option<Vec<u8>> {
    let mut off = 12usize;
    let mut labels = Vec::new();
    while off < query.len() {
        let l = usize::from(query[off]);
        off += 1;
        if l == 0 {
            break;
        }
        labels.push(std::str::from_utf8(&query[off..off + l]).ok()?.to_string());
        off += l;
    }
    let full = labels.join(".");
    let stripped = full.strip_suffix(&format!(".{zone}"))?;
    let joined = stripped.replace('.', "");
    base32_decode_lower(&joined)
}

#[test]
fn dns_tunnel_base32_aead_and_label_bounds() {
    let secret = [0x11u8; 32];
    let sid = [0x22u8; 8];
    let (up_key, dn_key) = match derive_dns_tunnel_keys(&secret, &sid) {
        Ok(v) => v,
        Err(e) => panic!("kdf failed: {e}"),
    };
    let sealed = match seal_dns_tunnel_frame(&up_key, 1, 1, 0, b"secret-msg") {
        Ok(v) => v,
        Err(e) => panic!("seal failed: {e}"),
    };
    assert!(!sealed.windows(10).any(|w| w == b"secret-msg"));
    assert!(open_dns_tunnel_frame(&dn_key, 2, 1, &sealed).is_err());
    let (flags, plain) = match open_dns_tunnel_frame(&up_key, 1, 1, &sealed) {
        Ok(v) => v,
        Err(e) => panic!("open failed: {e}"),
    };
    assert_eq!(flags, 0);
    assert_eq!(plain, b"secret-msg");

    let q = match build_dns_tunnel_query(DnsTunnelQuerySpec {
        tx_id: 0x1234,
        zone: "t.example.com",
        sid: &sid,
        client_pub: Some(&[0x33u8; 32]),
        seq: 1,
        sealed: &sealed,
        max_label_bytes: 63,
        max_qname_bytes: 220,
        record_type: bootfi_model::DnsTunnelRecordType::Txt,
    }) {
        Ok(v) => v,
        Err(e) => panic!("query build failed: {e}"),
    };
    assert!(q.len() < 260);
}

#[tokio::test]
async fn dns_tunnel_udp_loopback_echoes_encrypted_frames() {
    let srv_sock = match UdpSocket::bind("127.0.0.1:0").await {
        Ok(s) => s,
        Err(e) => panic!("bind failed: {e}"),
    };
    let Ok(srv_addr) = srv_sock.local_addr() else {
        panic!("addr failed");
    };
    let srv_priv = StaticSecret::from([0x42u8; 32]);
    let srv_pub = PublicKey::from(&srv_priv).to_bytes();

    let srv_task = tokio::spawn(async move {
        let mut buf = [0u8; 1500];
        let mut session_keys: Option<([u8; 32], [u8; 32])> = None;
        let mut dn_seq = 1u64;
        loop {
            let Ok((n, peer)) = srv_sock.recv_from(&mut buf).await else {
                break;
            };
            let query = &buf[..n];
            let Some(raw) = decode_query_labels_raw(query, "t.example.com") else {
                continue;
            };
            let has_pk = raw[0] == 1;
            let mut pos = 1usize;
            if has_pk {
                let mut cpk = [0u8; 32];
                cpk.copy_from_slice(&raw[pos..pos + 32]);
                pos += 32;
                let sid: [u8; 8] = raw[pos..pos + 8].try_into().unwrap_or([0u8; 8]);
                pos += 8;
                let shared = srv_priv.diffie_hellman(&PublicKey::from(cpk)).to_bytes();
                session_keys = derive_dns_tunnel_keys(&shared, &sid).ok();
            } else {
                pos += 8;
            }
            let seq = u64::from_be_bytes(raw[pos..pos + 8].try_into().unwrap_or([0u8; 8]));
            pos += 8;
            let Some((up_key, dn_key)) = session_keys else {
                continue;
            };
            let Ok((flags, plain)) = open_dns_tunnel_frame(&up_key, 1, seq, &raw[pos..]) else {
                continue;
            };
            let reply_plain = if seq == 1 || (flags & FRAME_FLAG_POLL) != 0 {
                Vec::new()
            } else {
                plain
            };
            let reply_flags = if (flags & FRAME_FLAG_FIN) != 0 {
                FRAME_FLAG_FIN
            } else {
                0
            };
            let Ok(sealed_dn) =
                seal_dns_tunnel_frame(&dn_key, 2, dn_seq, reply_flags, &reply_plain)
            else {
                continue;
            };
            dn_seq = dn_seq.saturating_add(1);
            let resp = build_txt_answer(query, &sealed_dn);
            let _ = srv_sock.send_to(&resp, peer).await;
            if (flags & FRAME_FLAG_FIN) != 0 {
                break;
            }
        }
    });

    let cfg = DnsTunnelConfig {
        domain: "t.example.com".to_string(),
        resolver: srv_addr.to_string(),
        transport: DnsTunnelTransport::Udp,
        server_pubkey_hex: hex::encode(srv_pub),
        max_label_bytes: 63,
        max_qname_bytes: 220,
        poll_interval_ms: 50,
        desync_mode: bootfi_model::TcpDesyncMode::Auto,
        allow_ipv6: false,
        resolvers: Vec::new(),
        record_type: bootfi_model::DnsTunnelRecordType::Txt,
        protocol: bootfi_model::DnsTunnelProtocol::BootfiArq,
    };
    let mut tunnel = match connect_dns_tunnel(
        &cfg,
        "example.com",
        443,
        &TlsClientProfile::default(),
        &LocalCompatProfile::default(),
        Duration::from_secs(2),
        Arc::new(NoopProtector),
    )
    .await
    {
        Ok(t) => t,
        Err(e) => panic!("connect_dns_tunnel failed: {e}"),
    };
    if let Err(e) = tunnel.write_all(b"hello-dnst-e2e").await {
        panic!("write failed: {e}");
    }
    let mut got = [0u8; 14];
    if let Err(e) = tokio::time::timeout(Duration::from_secs(2), tunnel.read_exact(&mut got)).await
    {
        panic!("read timed out: {e}");
    }
    assert_eq!(&got, b"hello-dnst-e2e");
    let _ = tunnel.shutdown().await;
    let _ = srv_task.await;
}

#[test]
fn dns_arq_recovers_losslessly_under_30pct_loss_and_reordering() {
    let mut tx = DnsArqSession::new(8);
    let mut rx = DnsArqSession::new(8);
    let mut now = Instant::now();
    let total = 30usize;
    let mut expected = Vec::new();
    let mut received = Vec::new();
    let mut next_input = 0usize;
    let mut in_flight: Vec<(u32, Vec<u8>)> = Vec::new();
    let mut rng_state = 0x1234_5678_9abc_def0u64;

    let mut next_rand = || -> u64 {
        rng_state = rng_state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        rng_state >> 33
    };

    for _tick in 0..400 {
        while next_input < total && tx.can_send() {
            let chunk = vec![next_input as u8; 4];
            expected.push(chunk.clone());
            if let Some(seq) = tx.enqueue_tx(chunk.clone(), now) {
                in_flight.push((seq, chunk));
            }
            next_input += 1;
        }
        // Simulate ~30% packet drop and reverse delivery order for OOO arrival.
        let batch: Vec<_> = in_flight.drain(..).rev().collect();
        for (seq, data) in batch {
            if (next_rand() % 10) < 3 {
                continue; // 30% simulated loss
            }
            let (ready, ack_seq, sack_mask) = rx.on_rx(seq, data);
            received.extend(ready);
            tx.on_ack(ack_seq, sack_mask, now);
        }
        if next_input == total && !tx.has_in_flight() {
            break;
        }
        now += Duration::from_millis(250);
        for (seq, data) in tx.collect_retransmits(now) {
            in_flight.push((seq, data));
        }
    }
    assert_eq!(received, expected);
}

#[test]
fn dns_arq_handles_u32_wraparound_without_panic_or_premature_ack() {
    let start = u32::MAX - 1;
    let mut tx = DnsArqSession::with_start_seq(4, start);
    let mut rx = DnsArqSession::with_start_seq(4, start);
    let now = Instant::now();
    let s0 = tx.enqueue_tx(b"a".to_vec(), now);
    let s1 = tx.enqueue_tx(b"b".to_vec(), now);
    let s2 = tx.enqueue_tx(b"c".to_vec(), now);
    assert_eq!(s0, Some(u32::MAX - 1));
    assert_eq!(s1, Some(u32::MAX));
    assert_eq!(s2, Some(0));
    let (ready0, ack0, _) = rx.on_rx(u32::MAX - 1, b"a".to_vec());
    assert_eq!(ready0, vec![b"a".to_vec()]);
    assert_eq!(ack0, u32::MAX - 1);
    tx.on_ack(ack0, 0, now);
    assert!(tx.send_unacked.contains_key(&0));
    let (ready1, ack1, _) = rx.on_rx(u32::MAX, b"b".to_vec());
    assert_eq!(ready1, vec![b"b".to_vec()]);
    assert_eq!(ack1, u32::MAX);
    tx.on_ack(ack1, 0, now);
    assert!(tx.send_unacked.contains_key(&0));
    let (ready2, ack2, _) = rx.on_rx(0, b"c".to_vec());
    assert_eq!(ready2, vec![b"c".to_vec()]);
    assert_eq!(ack2, 0);
    tx.on_ack(ack2, 0, now);
    assert!(!tx.has_in_flight());
}

#[test]
fn iter3_dns_tunnel_query_sets_qtype_and_rejects_empty_labels() {
    let sid = [1u8, 2, 3, 4, 5, 6, 7, 8];
    let payload = b"hello";
    let Ok(q_https) = build_dns_tunnel_query_for_type(DnsTunnelQuerySpec {
        tx_id: 0x1234,
        zone: "t.example.com",
        sid: &sid,
        client_pub: None,
        seq: 1,
        sealed: payload,
        max_label_bytes: 60,
        max_qname_bytes: 240,
        record_type: bootfi_model::DnsTunnelRecordType::HttpsSvc,
    }) else {
        panic!("expected valid HTTPS SVC query");
    };
    assert_eq!(
        &q_https[q_https.len() - 4..q_https.len() - 2],
        &65u16.to_be_bytes()
    );

    let Ok(q_aaaa) = build_dns_tunnel_query_for_type(DnsTunnelQuerySpec {
        tx_id: 0x1235,
        zone: "t.example.com",
        sid: &sid,
        client_pub: None,
        seq: 1,
        sealed: payload,
        max_label_bytes: 60,
        max_qname_bytes: 240,
        record_type: bootfi_model::DnsTunnelRecordType::Aaaa,
    }) else {
        panic!("expected valid AAAA query");
    };
    assert_eq!(
        &q_aaaa[q_aaaa.len() - 4..q_aaaa.len() - 2],
        &28u16.to_be_bytes()
    );

    let bad_zone = build_dns_tunnel_query_for_type(DnsTunnelQuerySpec {
        tx_id: 0x1236,
        zone: "t..example.com",
        sid: &sid,
        client_pub: None,
        seq: 1,
        sealed: payload,
        max_label_bytes: 60,
        max_qname_bytes: 240,
        record_type: bootfi_model::DnsTunnelRecordType::Txt,
    });
    assert!(matches!(bad_zone, Err(TransportError::InvalidConfig(_))));
}

#[test]
fn dns_tunnel_base32_record_extractors_resync_and_chunk_limits() {
    for raw in [&b""[..], b"a", b"ab", b"abc", b"abcd", b"abcde", b"hello!"] {
        let enc = base32_encode_lower(raw);
        assert_eq!(base32_decode_lower(&enc).as_deref(), Some(raw));
    }
    assert_eq!(base32_decode_lower("!!!"), None);

    assert_eq!(
        dns_tunnel_record_type_code(bootfi_model::DnsTunnelRecordType::Txt),
        16
    );
    assert_eq!(
        dns_tunnel_record_type_code(bootfi_model::DnsTunnelRecordType::HttpsSvc),
        65
    );
    assert_eq!(
        dns_tunnel_record_type_code(bootfi_model::DnsTunnelRecordType::Aaaa),
        28
    );
    assert!(seq_gt(0, u32::MAX));
    assert!(seq_le(u32::MAX, 0));
    assert!(max_dns_tunnel_chunk_bytes("t.example.com", 63, 220, false) > 0);

    // HTTPS/SVCB key=65280 extraction & AAAA extraction.
    let Ok(mut q_https) = crate::dns::build_dns_query(0x55, "q.t.example.com", 65) else {
        panic!("q_https");
    };
    q_https[2] = 0x81;
    q_https[3] = 0x80;
    q_https[6..8].copy_from_slice(&1u16.to_be_bytes());
    let mut rdata = vec![0x00, 0x01, 0x00];
    rdata.extend_from_slice(&65280u16.to_be_bytes());
    rdata.extend_from_slice(&4u16.to_be_bytes());
    rdata.extend_from_slice(b"pong");
    q_https.extend_from_slice(&[0xc0, 0x0c]);
    q_https.extend_from_slice(&65u16.to_be_bytes());
    q_https.extend_from_slice(&1u16.to_be_bytes());
    q_https.extend_from_slice(&60u32.to_be_bytes());
    q_https.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    q_https.extend_from_slice(&rdata);
    assert!(is_valid_dns_ok_response(&q_https, 0x55));
    assert!(!is_valid_dns_ok_response(&q_https, 0x56));
    assert_eq!(
        extract_dns_tunnel_record_payload(&q_https, bootfi_model::DnsTunnelRecordType::HttpsSvc),
        Some(b"pong".to_vec())
    );

    let Ok(mut q_aaaa) = crate::dns::build_dns_query(0x66, "q.t.example.com", 28) else {
        panic!("q_aaaa");
    };
    q_aaaa[2] = 0x81;
    q_aaaa[3] = 0x80;
    q_aaaa[6..8].copy_from_slice(&1u16.to_be_bytes());
    q_aaaa.extend_from_slice(&[0xc0, 0x0c]);
    q_aaaa.extend_from_slice(&28u16.to_be_bytes());
    q_aaaa.extend_from_slice(&1u16.to_be_bytes());
    q_aaaa.extend_from_slice(&60u32.to_be_bytes());
    q_aaaa.extend_from_slice(&16u16.to_be_bytes());
    let addr_bytes = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    q_aaaa.extend_from_slice(&addr_bytes);
    assert_eq!(
        extract_dns_tunnel_record_payload(&q_aaaa, bootfi_model::DnsTunnelRecordType::Aaaa),
        Some(addr_bytes.to_vec())
    );

    // try_open_dns_dn_frame forward resync under ARQ vs strict failure without ARQ.
    let Ok((_, dn_key)) = derive_dns_tunnel_keys(&[0xaa; 32], &[0xbb; 8]) else {
        panic!("kdf");
    };
    let Ok(sealed_skip) = seal_dns_tunnel_frame(&dn_key, 2, 4, FRAME_FLAG_POLL, b"ok") else {
        panic!("seal");
    };
    assert!(try_open_dns_dn_frame(&dn_key, 1, &sealed_skip, false).is_err());
    let Ok((flags, plain, next_seq)) = try_open_dns_dn_frame(&dn_key, 1, &sealed_skip, true) else {
        panic!("resync failed");
    };
    assert_eq!(flags, FRAME_FLAG_POLL);
    assert_eq!(plain, b"ok");
    assert_eq!(next_seq, 5);
    assert!(try_open_dns_dn_frame(&dn_key, 1, &[0u8; 3], true).is_err());
}
