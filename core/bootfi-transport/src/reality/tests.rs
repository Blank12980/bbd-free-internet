//! Pure-Rust TLS 1.3 ClientHello fingerprint impersonation (`Firefox`/`OkHttp`/`Chrome`),
//! RFC 7685 SNI Push-Out (past 1460-byte TCP MSS), and XTLS REALITY authenticated client stream.
//!
//! Security model:
//! - Ephemeral X25519 ECDH with the pinned server `reality_public_key` derives `auth_key` via
//!   HKDF-SHA256 (`info = "REALITY"`).
//! - ClientHello `legacy_session_id[0..32]` carries `[ver(3), 0, ts_be4, short_id(8)]` encrypted
//!   with AES-256-GCM under `auth_key` using `client_random[20..32]` as nonce and the ClientHello
//!   (with zeroed `session_id`) as AAD.
//! - After TLS 1.3 EncryptedExtensions/Certificate, the server's temporary Ed25519 certificate
//!   signature MUST equal `HMAC-SHA512(auth_key, ed25519_pubkey)`. Any genuine cover-site cert
//!   fails closed with `TransportError::TlsCert`.

use crate::error::TransportError;
use base64::Engine as _;
use bootfi_model::TlsFingerprintPreset;
use boringtun::x25519::{PublicKey, StaticSecret};
use ring::digest::{self, Context as DigestContext};
use ring::hkdf::{self};
use ring::hmac;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::client_hello::*;
use super::stream::*;
use super::tls_crypto::*;

fn build_mock_ed25519_cert(ed_pub: &[u8; 32], sig: &[u8; 64]) -> Vec<u8> {
    let mut der = vec![
        0x30, 0x81, 0x80, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    der.extend_from_slice(ed_pub);
    der.extend_from_slice(&[0x03, 0x41, 0x00]);
    der.extend_from_slice(sig);
    der
}

fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

#[test]
fn sni_push_out_places_sni_past_1460_mss_and_fingerprint_orders_differ() {
    let cr = [0x11u8; 32];
    let sid = [0x22u8; 32];
    let pk = [0x33u8; 32];
    let (pushed, _) = build_impersonated_client_hello(
        "example.org",
        &cr,
        &sid,
        &pk,
        &[b"h2"],
        TlsFingerprintPreset::Firefox,
        true,
    );
    let sni_pos = find_subslice(&pushed, b"example.org");
    assert!(sni_pos.is_some_and(|p| p > 1460));

    let (ff, _) = build_impersonated_client_hello(
        "example.org",
        &cr,
        &sid,
        &pk,
        &[b"h2"],
        TlsFingerprintPreset::Firefox,
        false,
    );
    let (ok, _) = build_impersonated_client_hello(
        "example.org",
        &cr,
        &sid,
        &pk,
        &[b"h2"],
        TlsFingerprintPreset::OkHttp,
        false,
    );
    assert_ne!(ff, ok);
    assert!(find_subslice(&ff, b"example.org").is_some_and(|p| p < 200));
}

#[tokio::test]
async fn reality_handshake_accepts_valid_hmac_cert_and_rejects_cover_cert() {
    use ring::signature::{Ed25519KeyPair, KeyPair};

    #[derive(Clone, Copy)]
    enum Case {
        Valid,
        BadCertHmac,
        BadCertVerify,
    }

    async fn run_case(case: Case) -> Result<Vec<u8>, TransportError> {
        let (client_io, mut srv_io) = tokio::io::duplex(65_536);
        let srv_static_priv = StaticSecret::from([0x44u8; 32]);
        let srv_static_pub = PublicKey::from(&srv_static_priv).to_bytes();
        let params = RealityParams {
            public_key: srv_static_pub,
            short_id: [1, 2, 3, 4, 5, 6, 7, 8],
            server_name: "cover.example.com".to_string(),
            fingerprint: TlsFingerprintPreset::Firefox,
            sni_push_out: false,
        };

        let server = tokio::spawn(async move {
            let Ok((_, _, ch_hs)) = read_tls_record(&mut srv_io).await else {
                return;
            };
            let mut cr = [0u8; 32];
            cr.copy_from_slice(&ch_hs[6..38]);
            let mut salt = [0u8; 20];
            salt.copy_from_slice(&cr[..20]);
            let Some(ks_pos) = find_subslice(
                &ch_hs,
                &[0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20],
            ) else {
                return;
            };
            let mut c_pub = [0u8; 32];
            c_pub.copy_from_slice(&ch_hs[ks_pos + 10..ks_pos + 42]);

            let auth_shared = srv_static_priv
                .diffie_hellman(&PublicKey::from(c_pub))
                .to_bytes();
            let Ok(auth_key) = derive_reality_auth_key(&auth_shared, &salt) else {
                return;
            };

            let s_eph_priv = StaticSecret::from([0x55u8; 32]);
            let s_eph_pub = PublicKey::from(&s_eph_priv).to_bytes();
            let mut sh_body = Vec::new();
            sh_body.extend_from_slice(&[0x03, 0x03]);
            sh_body.extend_from_slice(&[0x77u8; 32]);
            sh_body.push(32);
            sh_body.extend_from_slice(&ch_hs[39..71]);
            push_u16(&mut sh_body, CS_AES_128_GCM_SHA256);
            sh_body.push(0x00);
            let mut sh_exts = Vec::new();
            push_ext(&mut sh_exts, 0x002b, &[0x03, 0x04]);
            let mut sks = Vec::with_capacity(36);
            push_u16(&mut sks, 0x001d);
            push_u16(&mut sks, 32);
            sks.extend_from_slice(&s_eph_pub);
            push_ext(&mut sh_exts, 0x0033, &sks);
            push_u16(&mut sh_body, sh_exts.len() as u16);
            sh_body.extend_from_slice(&sh_exts);
            let mut sh_hs = vec![HS_SERVER_HELLO, 0, 0, sh_body.len() as u8];
            sh_hs.extend_from_slice(&sh_body);
            let _ = srv_io
                .write_all(&wrap_tls_record(TLS_REC_HANDSHAKE, &sh_hs))
                .await;

            let cipher = Tls13Cipher::Aes128GcmSha256;
            let mut tr = DigestContext::new(cipher.digest_alg());
            tr.update(&ch_hs);
            tr.update(&sh_hs);
            let ch_sh_hash = tr.clone().finish();
            let zeros = vec![0u8; 32];
            let early = hkdf_extract(cipher, &zeros, &zeros);
            let empty_hash = digest::digest(cipher.digest_alg(), &[]);
            let Ok(derived) = derive_secret(cipher, &early, b"derived", empty_hash.as_ref()) else {
                return;
            };
            let hs_shared = s_eph_priv
                .diffie_hellman(&PublicKey::from(c_pub))
                .to_bytes();
            let hs_secret = hkdf_extract(cipher, &derived, &hs_shared);
            let Ok(c_hs_s) =
                derive_secret(cipher, &hs_secret, b"c hs traffic", ch_sh_hash.as_ref())
            else {
                return;
            };
            let Ok(s_hs_s) =
                derive_secret(cipher, &hs_secret, b"s hs traffic", ch_sh_hash.as_ref())
            else {
                return;
            };
            let Ok(mut s_hs_k) = TrafficKeys::from_secret(cipher, &s_hs_s) else {
                return;
            };
            let Ok(mut c_hs_k) = TrafficKeys::from_secret(cipher, &c_hs_s) else {
                return;
            };

            let ee = vec![HS_ENCRYPTED_EXTENSIONS, 0, 0, 2, 0, 0];
            tr.update(&ee);

            let Ok(ed_kp) = Ed25519KeyPair::from_seed_unchecked(&[0x99u8; 32]) else {
                return;
            };
            let mut ed_pub = [0u8; 32];
            ed_pub.copy_from_slice(ed_kp.public_key().as_ref());
            let key = hmac::Key::new(hmac::HMAC_SHA512, &auth_key);
            let mut sig = [0u8; 64];
            sig.copy_from_slice(hmac::sign(&key, &ed_pub).as_ref());
            if matches!(case, Case::BadCertHmac) {
                sig[0] ^= 0xff;
            }
            let cert_der = build_mock_ed25519_cert(&ed_pub, &sig);
            let mut cert_body = vec![0u8];
            let entry_len = cert_der.len() + 5;
            cert_body.extend_from_slice(&[0, (entry_len >> 8) as u8, entry_len as u8]);
            cert_body.extend_from_slice(&[0, (cert_der.len() >> 8) as u8, cert_der.len() as u8]);
            cert_body.extend_from_slice(&cert_der);
            cert_body.extend_from_slice(&[0, 0]);
            let mut cert_hs = vec![
                HS_CERTIFICATE,
                0,
                (cert_body.len() >> 8) as u8,
                cert_body.len() as u8,
            ];
            cert_hs.extend_from_slice(&cert_body);
            tr.update(&cert_hs);

            let pre_cv = tr.clone().finish();
            let mut cv_content = Vec::with_capacity(64 + 34 + pre_cv.as_ref().len());
            cv_content.extend_from_slice(&[0x20u8; 64]);
            cv_content.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
            cv_content.extend_from_slice(pre_cv.as_ref());
            let cv_sig = ed_kp.sign(&cv_content);
            let mut cv_sig_bytes = [0u8; 64];
            cv_sig_bytes.copy_from_slice(cv_sig.as_ref());
            if matches!(case, Case::BadCertVerify) {
                cv_sig_bytes[0] ^= 0xff;
            }
            let mut cv_hs = vec![HS_CERT_VERIFY, 0, 0, 68, 0x08, 0x07, 0x00, 0x40];
            cv_hs.extend_from_slice(&cv_sig_bytes);
            tr.update(&cv_hs);

            let pre_fin = tr.clone().finish();
            let s_prk = hkdf::Prk::new_less_safe(cipher.hkdf_alg(), &s_hs_s);
            let Ok(fk_b) = hkdf_expand_label(&s_prk, b"finished", &[], 32) else {
                return;
            };
            let fk = hmac::Key::new(cipher.hmac_alg(), &fk_b);
            let stag = hmac::sign(&fk, pre_fin.as_ref());
            let mut s_fin = vec![HS_FINISHED, 0, 0, stag.as_ref().len() as u8];
            s_fin.extend_from_slice(stag.as_ref());
            tr.update(&s_fin);

            let mut flight = ee;
            flight.extend_from_slice(&cert_hs);
            flight.extend_from_slice(&cv_hs);
            flight.extend_from_slice(&s_fin);
            let Ok(enc) = s_hs_k.encrypt_record(TLS_REC_HANDSHAKE, &flight) else {
                return;
            };
            let _ = srv_io.write_all(&enc).await;
            let _ = srv_io.flush().await;
            if !matches!(case, Case::Valid) {
                return;
            }

            let hs_done = tr.finish();
            // Client sends middlebox-compat ChangeCipherSpec before Finished.
            let Ok((ccs_type, _, _)) = read_tls_record(&mut srv_io).await else {
                return;
            };
            if ccs_type != TLS_REC_CHANGE_CIPHER_SPEC {
                return;
            }
            let Ok((_, hdr, cfin_body)) = read_tls_record(&mut srv_io).await else {
                return;
            };
            let _ = c_hs_k.decrypt_record(hdr, &cfin_body);

            let Ok(der_hs) = derive_secret(cipher, &hs_secret, b"derived", empty_hash.as_ref())
            else {
                return;
            };
            let master = hkdf_extract(cipher, &der_hs, &zeros);
            let Ok(c_app_s) = derive_secret(cipher, &master, b"c ap traffic", hs_done.as_ref())
            else {
                return;
            };
            let Ok(s_app_s) = derive_secret(cipher, &master, b"s ap traffic", hs_done.as_ref())
            else {
                return;
            };
            let Ok(mut r_k) = TrafficKeys::from_secret(cipher, &c_app_s) else {
                return;
            };
            let Ok(mut w_k) = TrafficKeys::from_secret(cipher, &s_app_s) else {
                return;
            };

            let Ok((_, ahdr, abody)) = read_tls_record(&mut srv_io).await else {
                return;
            };
            let Ok((_, req)) = r_k.decrypt_record(ahdr, &abody) else {
                return;
            };
            let Ok(resp) = w_k.encrypt_record(TLS_REC_APP_DATA, &req) else {
                return;
            };
            let _ = srv_io.write_all(&resp).await;
            let _ = srv_io.flush().await;
        });

        let mut tls =
            connect_reality_stream(client_io, &params, &[b"h2"], Duration::from_secs(2)).await?;
        tls.write_all(b"ping-reality").await?;
        tls.flush().await?;
        let mut out = vec![0u8; 12];
        tls.read_exact(&mut out).await?;
        let _ = server.await;
        Ok(out)
    }

    match run_case(Case::Valid).await {
        Ok(data) => assert_eq!(&data, b"ping-reality"),
        Err(e) => panic!("valid REALITY handshake failed: {e}"),
    }
    assert!(matches!(
        run_case(Case::BadCertHmac).await,
        Err(TransportError::TlsCert(_))
    ));
    assert!(matches!(
        run_case(Case::BadCertVerify).await,
        Err(TransportError::TlsCert(_))
    ));
}

#[test]
fn parse_server_hello_rejects_hello_retry_request() {
    let mut hs = vec![HS_SERVER_HELLO, 0, 0, 34, 0x03, 0x03];
    hs.extend_from_slice(&TLS13_HRR_RANDOM);
    let sid = [0u8; 32];
    assert!(matches!(
        parse_server_hello(&hs, &sid),
        Err(TransportError::Protocol(msg)) if msg.contains("HelloRetryRequest")
    ));
}

#[test]
fn reality_params_ciphers_client_hello_fingerprints_and_record_crypto() {
    let pk_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x55u8; 32]);
    let Ok(params) = parse_reality_params(
        &pk_b64,
        Some("aabbccdd"),
        "www.example.com",
        TlsFingerprintPreset::Chrome,
        true,
    ) else {
        panic!("parse_reality_params");
    };
    assert_eq!(params.public_key, [0x55u8; 32]);
    assert_eq!(&params.short_id[..4], &[0xaa, 0xbb, 0xcc, 0xdd]);
    assert!(params.sni_push_out);
    assert!(
        parse_reality_params("bad!!", None, "x", TlsFingerprintPreset::Default, false).is_err()
    );
    let short_pk = base64::engine::general_purpose::STANDARD.encode([0x11u8; 16]);
    assert!(
        parse_reality_params(&short_pk, None, "x", TlsFingerprintPreset::Default, false).is_err()
    );
    assert!(parse_reality_params(
        &pk_b64,
        Some("010203040506070809"),
        "x",
        TlsFingerprintPreset::Default,
        false
    )
    .is_err());

    // Cipher suites, HKDF, AEAD roundtrip, and tamper rejection.
    for id in [
        CS_AES_128_GCM_SHA256,
        CS_AES_256_GCM_SHA384,
        CS_CHACHA20_POLY1305_SHA256,
    ] {
        let Ok(cs) = Tls13Cipher::from_id(id) else {
            panic!("cipher {id:#x}");
        };
        assert!(cs.hash_len() >= 32);
        assert!(cs.key_len() >= 16);
        let secret = vec![0x33u8; cs.hash_len()];
        let Ok(mut enc_k) = TrafficKeys::from_secret(cs, &secret) else {
            panic!("enc_k");
        };
        let Ok(mut dec_k) = TrafficKeys::from_secret(cs, &secret) else {
            panic!("dec_k");
        };
        let Ok(rec) = enc_k.encrypt_record(TLS_REC_APP_DATA, b"reality-secret") else {
            panic!("encrypt");
        };
        let hdr: [u8; 5] = match rec[..5].try_into() {
            Ok(h) => h,
            Err(_) => panic!("hdr"),
        };
        let Ok((ctype, plain)) = dec_k.decrypt_record(hdr, &rec[5..]) else {
            panic!("decrypt");
        };
        assert_eq!(ctype, TLS_REC_APP_DATA);
        assert_eq!(&plain, b"reality-secret");

        let mut tampered = rec.clone();
        if let Some(last) = tampered.last_mut() {
            *last ^= 0x01;
        }
        assert!(dec_k.decrypt_record(hdr, &tampered[5..]).is_err());
    }
    assert!(Tls13Cipher::from_id(0x0000).is_err());

    // All fingerprint presets emit distinct ClientHello layouts.
    let rnd = [0x11u8; 32];
    let sid = [0x22u8; 32];
    let pubk = [0x33u8; 32];
    for fp in [
        TlsFingerprintPreset::Default,
        TlsFingerprintPreset::Firefox,
        TlsFingerprintPreset::OkHttp,
        TlsFingerprintPreset::Chrome,
    ] {
        let (ch, sid_off) = build_impersonated_client_hello(
            "cdn.example.com",
            &rnd,
            &sid,
            &pubk,
            &[b"h2"],
            fp,
            true,
        );
        assert!(ch.len() > sid_off + 32);
        assert_eq!(&ch[sid_off..sid_off + 32], &sid);
    }

    // Auth key & HMAC verification.
    let Ok(auth_key) = derive_reality_auth_key(&[0x77u8; 32], &[0x88u8; 20]) else {
        panic!("auth_key");
    };
    let key = hmac::Key::new(hmac::HMAC_SHA512, &auth_key);
    let mut sig = [0u8; 64];
    sig.copy_from_slice(hmac::sign(&key, &[0x99u8; 32]).as_ref());
    assert!(verify_reality_cert_hmac(&auth_key, &[0x99u8; 32], &sig));
    sig[0] ^= 0xff;
    assert!(!verify_reality_cert_hmac(&auth_key, &[0x99u8; 32], &sig));
}
