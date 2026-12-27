//! Native Hysteria2 client over QUIC / HTTP/3 (`quinn` + `h3` + `h3-quinn`).
//!
//! Features:
//! - Optional Salamander UDP obfuscation (`BLAKE2b-256(password || salt8)` repeating XOR)
//! - Optional UDP port hopping (`port_hopping = "20000-20099,30000"`)
//! - Optional leaf-certificate SHA-256 pin verifier (`pin_sha256_hex`)
//! - HTTP/3 authentication (`POST https://hysteria/auth`, expects status `233`)
//! - TCP bidirectional stream framing (`varint(0x401) || addr || padding`)
//! - RFC 9221 QUIC datagram UDP relay (`session_id || packet_id || frag || addr || pad || payload`)

use crate::error::TransportError;
use crate::proxy::ProxyTarget;
use crate::tls::TlsClientProfile;
use bytes::Bytes;
use ring::digest::{digest, SHA256};
use rustls::pki_types::CertificateDer;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use super::salamander_tls::*;
use super::tunnel::*;

use crate::socket::NoopProtector;

#[test]
fn salamander_and_port_hopping_roundtrip() {
    let key = b"super-secret-salamander";
    let salt = [1, 2, 3, 4, 5, 6, 7, 8];
    let payload = b"quic-initial-packet-bytes";
    let obf = salamander_obfuscate(key, &salt, payload);
    assert_eq!(obf.len(), 8 + payload.len());
    assert_ne!(&obf[8..], payload);
    assert_eq!(
        salamander_deobfuscate(key, &obf).as_deref(),
        Some(payload.as_slice())
    );
    assert_eq!(salamander_deobfuscate(key, &[1, 2, 3]), None);

    let ports = parse_port_hopping(Some("20000-20003,30000"), 443);
    assert_eq!(ports, vec![20000, 20001, 20002, 20003, 30000]);
    assert_eq!(parse_port_hopping(None, 443), vec![443]);
}

#[test]
fn hy2_udp_datagram_roundtrip_filters_session() {
    let d = encode_hy2_udp_fragment(77, 3, 0, 1, "1.1.1.1:53", b"dnsq");
    assert_eq!(
        decode_hy2_udp_datagram(&d, 77).as_deref(),
        Some(&b"dnsq"[..])
    );
    assert_eq!(decode_hy2_udp_datagram(&d, 78), None);
    // Multi-fragment reassembly out-of-order.
    let mut r = FragReassembler::default();
    let f1 = encode_hy2_udp_fragment(9, 10, 1, 2, "1.1.1.1:53", b"world");
    let f0 = encode_hy2_udp_fragment(9, 10, 0, 2, "1.1.1.1:53", b"hello ");
    assert!(r.push(&f1, 9).is_none());
    assert_eq!(r.push(&f0, 9).as_deref(), Some(&b"hello world"[..]));
}

#[tokio::test]
async fn hysteria2_auth_and_tcp_stream_roundtrip_loopback() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let Ok(cert) = build_self_signed_test_cert("localhost") else {
        panic!("cert gen failed");
    };
    let pin_hex = hex::encode(digest(&SHA256, cert.0.as_ref()).as_ref());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut srv_tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap_or_else(|e| panic!("srv tls: {e}"))
        .with_no_client_auth()
        .with_single_cert(vec![cert.0], cert.1)
        .unwrap_or_else(|e| panic!("single cert: {e}"));
    srv_tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic_srv = quinn::crypto::rustls::QuicServerConfig::try_from(srv_tls)
        .unwrap_or_else(|e| panic!("quic srv: {e}"));
    let srv_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_srv));
    let Ok(bind_addr) = "127.0.0.1:0".parse::<SocketAddr>() else {
        panic!("bind addr");
    };
    let Ok(srv_ep) = quinn::Endpoint::server(srv_cfg, bind_addr) else {
        panic!("server ep");
    };
    let Ok(srv_addr) = srv_ep.local_addr() else {
        panic!("local addr");
    };

    let srv_task = tokio::spawn(async move {
        let Some(incoming) = srv_ep.accept().await else {
            return;
        };
        let Ok(conn) = incoming.await else {
            return;
        };
        let h3_conn = h3_quinn::Connection::new(conn.clone());
        let Ok(mut srv_h3) = h3::server::Connection::<_, Bytes>::new(h3_conn).await else {
            return;
        };
        let Ok(Some(resolver)) = srv_h3.accept().await else {
            return;
        };
        let Ok((req, mut stream)) = resolver.resolve_request().await else {
            return;
        };
        let ok = req
            .headers()
            .get("Hysteria-Auth")
            .and_then(|v| v.to_str().ok())
            == Some("pw-ok");
        let status = if ok { HY2_AUTH_STATUS } else { 401 };
        let Ok(resp) = http::Response::builder().status(status).body(()) else {
            return;
        };
        let _ = stream.send_response(resp).await;
        let _ = stream.finish().await;
        if !ok {
            return;
        }
        if let Ok((mut send, mut recv)) = conn.accept_bi().await {
            let mut hdr = [0u8; 64];
            let _ = recv.read(&mut hdr).await;
            let _ = send.write_all(&[0u8, 0u8, 0u8]).await;
            let mut buf = [0u8; 64];
            if let Ok(Some(n)) = recv.read(&mut buf).await {
                let _ = send.write_all(&buf[..n]).await;
            }
            let _ = send.finish();
            let _ = send.stopped().await;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    });

    let cfg = bootfi_model::Hysteria2Config {
        host: "127.0.0.1".to_string(),
        port: srv_addr.port(),
        port_hopping: None,
        password_ref: "hy2_pw".to_string(),
        salamander_password_ref: None,
        sni: "localhost".to_string(),
        pin_sha256_hex: Some(pin_hex),
        insecure: false,
        up_mbps: 10,
        down_mbps: 50,
        allow_ipv6: false,
        udp_enabled: true,
    };
    let target = ProxyTarget::Domain {
        host: "example.com".to_string(),
        port: 80,
    };
    let mut s = match connect_hysteria2_tcp(
        &cfg,
        "pw-ok",
        None,
        &target,
        &TlsClientProfile::default(),
        Duration::from_secs(3),
        &NoopProtector,
    )
    .await
    {
        Ok(s) => s,
        Err(e) => panic!("hy2 tcp connect failed: {e}"),
    };
    if let Err(e) = s.write_all(b"hy2-ping").await {
        panic!("write failed: {e}");
    }
    let mut out = [0u8; 8];
    if let Err(e) = s.read_exact(&mut out).await {
        panic!("read failed: {e}");
    }
    assert_eq!(&out, b"hy2-ping");
    let _ = srv_task.await;
}

pub(crate) fn build_loopback_tls_fixture(
    alpn_h2: bool,
) -> Result<(Vec<u8>, Arc<rustls::ServerConfig>), TransportError> {
    use base64::Engine as _;
    let (cert, key) = build_self_signed_test_cert("localhost")?;
    let b64 = base64::engine::general_purpose::STANDARD.encode(cert.as_ref());
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            pem.push_str(line);
            pem.push('\n');
        }
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    let mut scfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| TransportError::InvalidConfig(e.to_string()))?
    .with_no_client_auth()
    .with_single_cert(vec![cert], key)
    .map_err(|e| TransportError::InvalidConfig(e.to_string()))?;
    if alpn_h2 {
        scfg.alpn_protocols = vec![b"h2".to_vec()];
    }
    Ok((pem.into_bytes(), Arc::new(scfg)))
}

pub(crate) fn build_self_signed_test_cert(
    _cn: &str,
) -> Result<
    (
        CertificateDer<'static>,
        rustls_pki_types::PrivateKeyDer<'static>,
    ),
    TransportError,
> {
    use ring::signature::{Ed25519KeyPair, KeyPair};
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| TransportError::Protocol("ed25519 keygen failed".to_string()))?;
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
        .map_err(|_| TransportError::Protocol("ed25519 parse failed".to_string()))?;
    let pub_bytes = kp.public_key().as_ref();

    // Build minimal valid DER X.509 v3 self-signed Ed25519 certificate.
    fn tlv(tag: u8, val: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if val.len() < 128 {
            out.push(val.len() as u8);
        } else if val.len() < 256 {
            out.push(0x81);
            out.push(val.len() as u8);
        } else {
            out.push(0x82);
            out.push((val.len() >> 8) as u8);
            out.push((val.len() & 0xff) as u8);
        }
        out.extend_from_slice(val);
        out
    }
    let alg_id = tlv(0x30, &[0x06, 0x03, 0x2b, 0x65, 0x70]);
    let dn = tlv(
        0x30,
        &tlv(
            0x31,
            &tlv(
                0x30,
                &[
                    0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x09, b'l', b'o', b'c', b'a', b'l', b'h',
                    b'o', b's', b't',
                ],
            ),
        ),
    );
    let mut validity = tlv(0x17, b"250101000000Z");
    validity.extend_from_slice(&tlv(0x17, b"350101000000Z"));
    let validity = tlv(0x30, &validity);
    let mut spki_body = alg_id.clone();
    let mut pk_bs = vec![0x00];
    pk_bs.extend_from_slice(pub_bytes);
    spki_body.extend_from_slice(&tlv(0x03, &pk_bs));
    let spki = tlv(0x30, &spki_body);
    let san = tlv(
        0xa3,
        &tlv(
            0x30,
            &tlv(
                0x30,
                &[
                    0x06, 0x03, 0x55, 0x1d, 0x11, 0x04, 0x0d, 0x30, 0x0b, 0x82, 0x09, b'l', b'o',
                    b'c', b'a', b'l', b'h', b'o', b's', b't',
                ],
            ),
        ),
    );
    let mut tbs_body = tlv(0xa0, &tlv(0x02, &[0x02])); // v3
    tbs_body.extend_from_slice(&tlv(0x02, &[0x01])); // serial
    tbs_body.extend_from_slice(&alg_id);
    tbs_body.extend_from_slice(&dn);
    tbs_body.extend_from_slice(&validity);
    tbs_body.extend_from_slice(&dn);
    tbs_body.extend_from_slice(&spki);
    tbs_body.extend_from_slice(&san);
    let tbs = tlv(0x30, &tbs_body);
    let sig = kp.sign(&tbs);
    let mut sig_bs = vec![0x00];
    sig_bs.extend_from_slice(sig.as_ref());
    let mut cert_body = tbs;
    cert_body.extend_from_slice(&alg_id);
    cert_body.extend_from_slice(&tlv(0x03, &sig_bs));
    let cert_der = CertificateDer::from(tlv(0x30, &cert_body));
    let key_der = rustls_pki_types::PrivateKeyDer::Pkcs8(
        rustls_pki_types::PrivatePkcs8KeyDer::from(pkcs8.as_ref().to_vec()),
    );
    Ok((cert_der, key_der))
}
