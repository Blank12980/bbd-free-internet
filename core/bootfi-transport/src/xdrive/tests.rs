//! Addressless HTTP/object-storage ring-buffer slot relay (`XDRIVE` pattern).
//!
//! Maps a bidirectional TCP tunnel onto HTTP `PUT` / `GET` / optional `DELETE` object slots
//! rotating modulo `slot_count`, using compact `BXD1` sequence-numbered envelopes to prevent
//! stale or duplicate slot replays.

use crate::error::TransportError;
use crate::tls::TlsClientProfile;
use bootfi_model::{LocalCompatProfile, TcpDesyncMode, XdriveRelayConfig};
use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::AsyncWriteExt;

use super::codec_crypto::*;
use super::connect::*;
use super::stream::*;

use crate::socket::NoopProtector;
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;

#[test]
fn xdrive_frame_and_template_validation() {
    let encoded = encode_xdrive_frame(7, true, b"hello");
    let decoded = match decode_xdrive_frame(&encoded, 1024) {
        Ok(d) => d,
        Err(e) => panic!("decode failed: {e}"),
    };
    assert_eq!(decoded.seq, 7);
    assert!(decoded.fin);
    assert_eq!(decoded.payload, b"hello");
    assert!(decode_xdrive_frame(&encoded, 2).is_err());

    assert!(expand_xdrive_url_template("https://bucket.example/no-slot", "up", 0, 1).is_err());
    assert!(expand_xdrive_url_template("https://bucket.example/{bad}/{slot}", "up", 0, 1).is_err());
    assert!(expand_xdrive_url_template("http://bucket.example/{slot}", "up", 0, 1).is_err());
    let ok = expand_xdrive_url_template(
        "https://bucket.example/{dir}/slot-{slot}.bin?seq={seq}",
        "up",
        3,
        9,
    );
    assert!(ok.is_ok());
    if let Ok((parsed, target)) = ok {
        assert_eq!(parsed.host, "bucket.example");
        assert_eq!(target, "/up/slot-3.bin?seq=9");
    }
}

#[tokio::test]
async fn xdrive_ring_buffer_echo_wraps_slots_and_deletes_consumed() {
    let listener = match TcpListener::bind("127.0.0.1:0").await {
        Ok(l) => l,
        Err(e) => panic!("bind failed: {e}"),
    };
    let Ok(addr) = listener.local_addr() else {
        panic!("addr");
    };
    let store: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::new(Mutex::new(HashMap::new()));
    let delete_hits = Arc::new(AtomicUsize::new(0));
    let store_srv = Arc::clone(&store);
    let del_srv = Arc::clone(&delete_hits);

    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            let store_c = Arc::clone(&store_srv);
            let del_c = Arc::clone(&del_srv);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    let end = loop {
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
                    let Some(hdr_end) = end else {
                        return;
                    };
                    let head = String::from_utf8_lossy(&buf[..hdr_end]).to_string();
                    let mut parts = head.lines().next().unwrap_or("").split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let path = parts.next().unwrap_or("");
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
                    let body_start = hdr_end + 4;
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

                    match method {
                        "PUT" => {
                            // Loopback echo object store: mirror /up/{slot} directly to /dn/{slot}.
                            let dn_key = path.replacen("/up/", "/dn/", 1);
                            store_c
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .insert(dn_key, body);
                            let _ = s
                                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                                .await;
                        }
                        "GET" => {
                            let maybe = store_c
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .get(path)
                                .cloned();
                            match maybe {
                                Some(data) => {
                                    let hdr = format!(
                                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                                        data.len()
                                    );
                                    let _ = s.write_all(hdr.as_bytes()).await;
                                    let _ = s.write_all(&data).await;
                                }
                                None => {
                                    let _ = s
                                        .write_all(
                                            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n",
                                        )
                                        .await;
                                }
                            }
                        }
                        "DELETE" => {
                            del_c.fetch_add(1, Ordering::Relaxed);
                            store_c
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .remove(path);
                            let _ = s
                                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                                .await;
                        }
                        _ => {
                            let _ = s
                                .write_all(
                                    b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n",
                                )
                                .await;
                        }
                    }
                }
            });
        }
    });

    let cfg = XdriveRelayConfig {
        put_url_template: format!("http://{addr}/up/{{slot}}"),
        get_url_template: format!("http://{addr}/dn/{{slot}}"),
        delete_url_template: Some(format!("http://{addr}/dn/{{slot}}")),
        sni_override: None,
        auth_token_ref: None,
        desync_mode: TcpDesyncMode::Auto,
        allow_ipv6: false,
        slot_count: 3,
        max_chunk_bytes: 1024,
        poll_interval_ms: 50,
        storage_mode: bootfi_model::XdriveStorageMode::RawTemplate,
        s3_region: None,
        s3_access_key_id: None,
        s3_secret_key_ref: None,
        server_pubkey_hex: None,
    };
    let mut tunnel = match connect_xdrive_relay(
        XdriveRelayConnectReq {
            cfg: &cfg,
            target_host: "example.com",
            target_port: 443,
            auth_token: None,
            s3_secret_key: None,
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
        Err(e) => panic!("connect_xdrive_relay failed: {e}"),
    };

    // 5 chunks wrap around slot_count=3 while sequential DELETE keeps slots clean.
    let payload: Vec<u8> = (0..4500usize).map(|i| ((i * 7) % 251) as u8).collect();
    for chunk in payload.chunks(1024) {
        if let Err(e) = tunnel.write_all(chunk).await {
            panic!("write chunk failed: {e}");
        }
        if let Err(e) = tunnel.flush().await {
            panic!("flush failed: {e}");
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
    if let Err(e) = tunnel.shutdown().await {
        panic!("shutdown failed: {e}");
    }

    let mut received = Vec::new();
    if let Err(e) = tunnel.read_to_end(&mut received).await {
        panic!("read_to_end failed: {e}");
    }
    assert_eq!(received, payload);
    assert!(delete_hits.load(Ordering::Relaxed) >= 5);
    srv.abort();
}

#[test]
fn xdrive_s3_sigv4_is_deterministic_and_e2e_aead_roundtrips() {
    let (ph1, d1, auth1) = sign_s3_sigv4_headers(S3SigV4SignReq {
        method: "PUT",
        host: "bucket.s3.us-east-1.amazonaws.com",
        canonical_uri: "/slot/0",
        canonical_query: "",
        payload: b"hello-s3",
        region: "us-east-1",
        access_key_id: "AKIAIOSFODNN7EXAMPLE",
        secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        amz_date: "20261219T120000Z",
    });
    let (ph2, d2, auth2) = sign_s3_sigv4_headers(S3SigV4SignReq {
        method: "PUT",
        host: "bucket.s3.us-east-1.amazonaws.com",
        canonical_uri: "/slot/0",
        canonical_query: "",
        payload: b"hello-s3",
        region: "us-east-1",
        access_key_id: "AKIAIOSFODNN7EXAMPLE",
        secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        amz_date: "20261219T120000Z",
    });
    assert_eq!(ph1, ph2);
    assert_eq!(d1, d2);
    assert_eq!(auth1, auth2);
    assert!(auth1.starts_with(
        "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261219/us-east-1/s3/aws4_request"
    ));

    let srv_sk = [0x42u8; 32];
    let srv_pk = boringtun::x25519::PublicKey::from(&boringtun::x25519::StaticSecret::from(srv_sk))
        .to_bytes();
    let Ok(sealed) = seal_xdrive_e2e_payload(&srv_pk, 7, b"secret-xdrive-chunk") else {
        panic!("seal failed");
    };
    assert_ne!(&sealed[32..], b"secret-xdrive-chunk");
    match open_xdrive_e2e_payload(&srv_sk, 7, &sealed) {
        Ok(plain) => assert_eq!(&plain, b"secret-xdrive-chunk"),
        Err(e) => panic!("open failed: {e}"),
    }
    assert!(open_xdrive_e2e_payload(&srv_sk, 8, &sealed).is_err());

    // v2 context-bound E2E rejects cross-sid/dir/fin tampering and zero peer key.
    let Ok(sealed_v2) = seal_xdrive_e2e_payload_ctx(&srv_pk, "sid-a", "up", 5, false, b"ctx-chunk")
    else {
        panic!("seal_v2 failed");
    };
    assert_eq!(
        open_xdrive_e2e_payload_ctx(&srv_sk, "sid-a", "up", 5, false, &sealed_v2).ok(),
        Some(b"ctx-chunk".to_vec())
    );
    assert!(open_xdrive_e2e_payload_ctx(&srv_sk, "sid-b", "up", 5, false, &sealed_v2).is_err());
    assert!(open_xdrive_e2e_payload_ctx(&srv_sk, "sid-a", "dn", 5, false, &sealed_v2).is_err());
    assert!(open_xdrive_e2e_payload_ctx(&srv_sk, "sid-a", "up", 5, true, &sealed_v2).is_err());
    assert!(matches!(
        seal_xdrive_e2e_payload_ctx(&[0u8; 32], "sid-a", "up", 1, false, b"x"),
        Err(TransportError::Auth(_))
    ));

    let Ok((_, target)) = expand_xdrive_url_template_with_sid(
        "https://s3.example.com/{sid}/{dir}/{slot}?s={seq}",
        "up",
        3,
        9,
        "abc123",
    ) else {
        panic!("sid template failed");
    };
    assert_eq!(target, "/abc123/up/3?s=9");
}

#[test]
fn xdrive_helpers_auth_amz_date_sigv4_query_and_errors() {
    assert_eq!(unix_secs_to_amz_date(0), "19700101T000000Z");
    assert_eq!(unix_secs_to_amz_date(1_700_000_000), "20231114T221320Z");
    assert_eq!(format_auth_header(None).ok(), Some(String::new()));
    assert_eq!(format_auth_header(Some("  ")).ok(), Some(String::new()));
    assert_eq!(
        format_auth_header(Some("tok-1")).ok(),
        Some("Authorization: Bearer tok-1\r\n".to_string())
    );
    assert!(format_auth_header(Some("bad\ntok")).is_err());

    // Truncated/corrupt frames fail closed.
    assert!(decode_xdrive_frame(&[0u8; 4], 1024).is_err());
    let encoded = encode_xdrive_frame(3, false, b"abc");
    assert!(decode_xdrive_frame(&encoded[..encoded.len() - 1], 1024).is_err());

    // SigV4 canonical query sorting & short amz_date path.
    let (_, _, auth) = sign_s3_sigv4_headers(S3SigV4SignReq {
        method: "GET",
        host: "b.s3.eu-central-1.amazonaws.com",
        canonical_uri: "/obj",
        canonical_query: "z=1&a=hello%20world",
        payload: b"",
        region: "eu-central-1",
        access_key_id: "AKID",
        secret_access_key: "SECRET",
        amz_date: "20261219T000000Z",
    });
    assert!(auth.contains("20261219/eu-central-1/s3/aws4_request"));

    assert_eq!(
        transport_to_io(TransportError::Auth("a".into())).kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        transport_to_io(TransportError::Timeout("t".into())).kind(),
        io::ErrorKind::TimedOut
    );
    assert_eq!(
        transport_to_io(TransportError::Protocol("p".into())).kind(),
        io::ErrorKind::ConnectionAborted
    );
}

#[tokio::test]
async fn xdrive_probe_loopback_handles_200_404_500_and_s3_validation() {
    let Ok(listener) = TcpListener::bind("127.0.0.1:0").await else {
        panic!("bind");
    };
    let Ok(addr) = listener.local_addr() else {
        panic!("addr");
    };
    let srv = tokio::spawn(async move {
        for status in ["200 OK", "404 Not Found", "500 Internal Server Error"] {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            let mut req = [0u8; 2048];
            let _ = s.read(&mut req).await;
            let resp = format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n");
            let _ = s.write_all(resp.as_bytes()).await;
        }
    });
    let base_cfg = XdriveRelayConfig {
        put_url_template: format!("http://{addr}/up/{{slot}}"),
        get_url_template: format!("http://{addr}/dn/{{slot}}"),
        delete_url_template: None,
        sni_override: None,
        auth_token_ref: None,
        desync_mode: TcpDesyncMode::Auto,
        allow_ipv6: false,
        slot_count: 2,
        max_chunk_bytes: 512,
        poll_interval_ms: 50,
        storage_mode: bootfi_model::XdriveStorageMode::RawTemplate,
        s3_region: None,
        s3_access_key_id: None,
        s3_secret_key_ref: None,
        server_pubkey_hex: None,
    };
    assert!(probe_xdrive_relay(
        &base_cfg,
        None,
        &TlsClientProfile::default(),
        Duration::from_secs(2),
        Arc::new(NoopProtector),
    )
    .await
    .is_ok());

    let mut s3_cfg = base_cfg.clone();
    s3_cfg.storage_mode = bootfi_model::XdriveStorageMode::S3SigV4;
    assert!(probe_xdrive_relay_with_secrets(
        &s3_cfg,
        None,
        None,
        &TlsClientProfile::default(),
        Duration::from_secs(1),
        Arc::new(NoopProtector),
    )
    .await
    .is_err());
    s3_cfg.s3_region = Some("us-east-1".into());
    s3_cfg.s3_access_key_id = Some("AKID".into());
    assert!(matches!(
        probe_xdrive_relay_with_secrets(
            &s3_cfg,
            None,
            None,
            &TlsClientProfile::default(),
            Duration::from_secs(1),
            Arc::new(NoopProtector),
        )
        .await,
        Err(TransportError::Auth(_))
    ));
    assert!(probe_xdrive_relay_with_secrets(
        &s3_cfg,
        None,
        Some("SECRET"),
        &TlsClientProfile::default(),
        Duration::from_secs(2),
        Arc::new(NoopProtector),
    )
    .await
    .is_ok());
    assert!(matches!(
        probe_xdrive_relay_with_secrets(
            &base_cfg,
            None,
            None,
            &TlsClientProfile::default(),
            Duration::from_secs(2),
            Arc::new(NoopProtector),
        )
        .await,
        Err(TransportError::Protocol(_))
    ));
    let _ = srv.await;
}
