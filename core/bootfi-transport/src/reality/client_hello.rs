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
use ring::hkdf::{self, HKDF_SHA256};
use ring::hmac;

pub(super) const TLS_REC_CHANGE_CIPHER_SPEC: u8 = 0x14;
pub(super) const TLS_REC_ALERT: u8 = 0x15;
pub(super) const TLS_REC_HANDSHAKE: u8 = 0x16;
pub(super) const TLS_REC_APP_DATA: u8 = 0x17;

pub(super) const HS_CLIENT_HELLO: u8 = 1;
pub(super) const HS_SERVER_HELLO: u8 = 2;
pub(super) const HS_NEW_SESSION_TICKET: u8 = 4;
pub(super) const HS_ENCRYPTED_EXTENSIONS: u8 = 8;
pub(super) const HS_CERTIFICATE: u8 = 11;
pub(super) const HS_CERT_VERIFY: u8 = 15;
pub(super) const HS_FINISHED: u8 = 20;

pub(super) const CS_AES_128_GCM_SHA256: u16 = 0x1301;
pub(super) const CS_AES_256_GCM_SHA384: u16 = 0x1302;
pub(super) const CS_CHACHA20_POLY1305_SHA256: u16 = 0x1303;

pub(super) const MAX_TLS_RECORD_PAYLOAD: usize = 16_384;
pub(super) const MAX_TLS_RECORD_WIRE: usize = 18_432;

/// Parsed REALITY node credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RealityParams {
    pub public_key: [u8; 32],
    pub short_id: [u8; 8],
    pub server_name: String,
    pub fingerprint: TlsFingerprintPreset,
    pub sni_push_out: bool,
}

/// Decodes base64/base64url REALITY public key (32 bytes) and optional hex short_id (<= 8 bytes).
pub fn parse_reality_params(
    public_key_b64: &str,
    short_id_hex: Option<&str>,
    server_name: &str,
    fingerprint: TlsFingerprintPreset,
    sni_push_out: bool,
) -> Result<RealityParams, TransportError> {
    let trimmed = public_key_b64.trim();
    let pk_vec = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(trimmed))
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(trimmed))
        .map_err(|e| TransportError::InvalidConfig(format!("invalid REALITY public key: {e}")))?;
    if pk_vec.len() != 32 {
        return Err(TransportError::InvalidConfig(
            "REALITY public key must be 32 bytes".to_string(),
        ));
    }
    let mut public_key = [0u8; 32];
    public_key.copy_from_slice(&pk_vec);

    let mut short_id = [0u8; 8];
    if let Some(hex_raw) = short_id_hex.map(str::trim).filter(|s| !s.is_empty()) {
        let sid_bytes = hex::decode(hex_raw)
            .map_err(|e| TransportError::InvalidConfig(format!("invalid REALITY short_id: {e}")))?;
        if sid_bytes.len() > 8 {
            return Err(TransportError::InvalidConfig(
                "REALITY short_id must be <= 8 bytes".to_string(),
            ));
        }
        short_id[..sid_bytes.len()].copy_from_slice(&sid_bytes);
    }

    Ok(RealityParams {
        public_key,
        short_id,
        server_name: server_name.trim().to_string(),
        fingerprint,
        sni_push_out,
    })
}

/// Derives the 32-byte REALITY auth key via HKDF-SHA256 from `ecdh_secret` and `salt`.
pub fn derive_reality_auth_key(
    ecdh_secret: &[u8; 32],
    salt: &[u8; 20],
) -> Result<[u8; 32], TransportError> {
    let prk = hkdf::Salt::new(HKDF_SHA256, salt).extract(ecdh_secret);
    let okm = prk
        .expand(&[b"REALITY"], hkdf::HKDF_SHA256)
        .map_err(|_| TransportError::Protocol("REALITY HKDF expand failed".to_string()))?;
    let mut out = [0u8; 32];
    okm.fill(&mut out)
        .map_err(|_| TransportError::Protocol("REALITY HKDF fill failed".to_string()))?;
    Ok(out)
}

/// Verifies that the server's temporary Ed25519 certificate carries `HMAC-SHA512(auth_key, pubkey)`.
pub fn verify_reality_cert_hmac(
    auth_key: &[u8; 32],
    ed25519_pubkey: &[u8; 32],
    cert_sig: &[u8; 64],
) -> bool {
    let key = hmac::Key::new(hmac::HMAC_SHA512, auth_key);
    hmac::verify(&key, ed25519_pubkey, cert_sig).is_ok()
}

pub(super) fn push_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}

pub(super) fn push_ext(out: &mut Vec<u8>, ext_type: u16, payload: &[u8]) {
    push_u16(out, ext_type);
    push_u16(out, payload.len() as u16);
    out.extend_from_slice(payload);
}

pub(super) fn encode_sni_ext(server_name: &str) -> Vec<u8> {
    let h = server_name.as_bytes();
    let list_len = 3 + h.len();
    let mut out = Vec::with_capacity(2 + list_len);
    push_u16(&mut out, list_len as u16);
    out.push(0x00); // host_name
    push_u16(&mut out, h.len() as u16);
    out.extend_from_slice(h);
    out
}

pub(super) fn encode_key_share_x25519(client_pub: &[u8; 32]) -> Vec<u8> {
    let mut entry = Vec::with_capacity(36);
    push_u16(&mut entry, 0x001d); // x25519
    push_u16(&mut entry, 32);
    entry.extend_from_slice(client_pub);
    let mut out = Vec::with_capacity(2 + entry.len());
    push_u16(&mut out, entry.len() as u16);
    out.extend_from_slice(&entry);
    out
}

/// Builds a TLS 1.3 ClientHello handshake message (without the 5-byte TLS record header)
/// with fingerprint-specific cipher/extension order and optional RFC 7685 SNI Push-Out.
///
/// Returns `(handshake_bytes, session_id_offset_within_handshake)`.
pub fn build_impersonated_client_hello(
    server_name: &str,
    client_random: &[u8; 32],
    session_id: &[u8; 32],
    client_x25519_pub: &[u8; 32],
    alpn: &[&[u8]],
    fingerprint: TlsFingerprintPreset,
    sni_push_out: bool,
) -> (Vec<u8>, usize) {
    let ciphers: &[u16] = match fingerprint {
        TlsFingerprintPreset::Firefox | TlsFingerprintPreset::Default => &[
            CS_AES_128_GCM_SHA256,
            CS_CHACHA20_POLY1305_SHA256,
            CS_AES_256_GCM_SHA384,
            0xc02b,
            0xc02f,
            0xcca9,
            0xcca8,
            0xc02c,
            0xc030,
        ],
        TlsFingerprintPreset::OkHttp => &[
            CS_AES_128_GCM_SHA256,
            CS_AES_256_GCM_SHA384,
            CS_CHACHA20_POLY1305_SHA256,
            0xc02b,
            0xc02f,
            0xc02c,
            0xc030,
            0xcca9,
            0xcca8,
        ],
        TlsFingerprintPreset::Chrome => &[
            CS_AES_128_GCM_SHA256,
            CS_AES_256_GCM_SHA384,
            CS_CHACHA20_POLY1305_SHA256,
            0xc02b,
            0xc02f,
            0xc02c,
            0xc030,
            0xcca9,
            0xcca8,
            0x009c,
            0x009d,
        ],
    };

    let mut exts = Vec::with_capacity(if sni_push_out { 1800 } else { 256 });

    if sni_push_out {
        // Place RFC 7685 padding extension BEFORE server_name so SNI lands strictly past 1460B MSS.
        let pad = vec![0u8; 1500];
        push_ext(&mut exts, 0x0015, &pad);
    }

    // server_name (0x0000)
    if !server_name.is_empty() {
        let sni = encode_sni_ext(server_name);
        push_ext(&mut exts, 0x0000, &sni);
    }

    // extended_master_secret (0x0017)
    push_ext(&mut exts, 0x0017, &[]);
    // renegotiation_info (0xff01)
    push_ext(&mut exts, 0xff01, &[0x00]);
    // supported_groups (0x000a)
    let groups: &[u8] = match fingerprint {
        TlsFingerprintPreset::Firefox | TlsFingerprintPreset::Default => {
            &[0x00, 0x08, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18, 0x00, 0x19]
        }
        TlsFingerprintPreset::OkHttp => &[0x00, 0x06, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18],
        TlsFingerprintPreset::Chrome => &[0x00, 0x06, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18],
    };
    push_ext(&mut exts, 0x000a, groups);
    // ec_point_formats (0x000b)
    push_ext(&mut exts, 0x000b, &[0x01, 0x00]);

    // application_layer_protocol_negotiation (0x0010)
    if !alpn.is_empty() {
        let mut alpn_list = Vec::new();
        for p in alpn {
            alpn_list.push(p.len() as u8);
            alpn_list.extend_from_slice(p);
        }
        let mut alpn_ext = Vec::with_capacity(2 + alpn_list.len());
        push_u16(&mut alpn_ext, alpn_list.len() as u16);
        alpn_ext.extend_from_slice(&alpn_list);
        push_ext(&mut exts, 0x0010, &alpn_ext);
    }

    // signature_algorithms (0x000d) — includes ed25519 (0x0807) for REALITY cert verify.
    let sig_algs: &[u8] = &[
        0x00, 0x14, 0x04, 0x03, 0x05, 0x03, 0x06, 0x03, 0x08, 0x04, 0x08, 0x05, 0x08, 0x06, 0x04,
        0x01, 0x05, 0x01, 0x06, 0x01, 0x08, 0x07,
    ];
    push_ext(&mut exts, 0x000d, sig_algs);

    // supported_versions (0x002b) -> TLS 1.3 only for REALITY.
    push_ext(&mut exts, 0x002b, &[0x02, 0x03, 0x04]);

    // psk_key_exchange_modes (0x002d)
    push_ext(&mut exts, 0x002d, &[0x01, 0x01]);

    // key_share (0x0033)
    let ks = encode_key_share_x25519(client_x25519_pub);
    push_ext(&mut exts, 0x0033, &ks);

    if matches!(fingerprint, TlsFingerprintPreset::Firefox) {
        // Firefox-distinctive record_size_limit (0x001c) = 0x4001.
        push_ext(&mut exts, 0x001c, &[0x40, 0x01]);
    }

    let mut body = Vec::with_capacity(80 + exts.len());
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version TLS 1.2
    body.extend_from_slice(client_random);
    body.push(32); // legacy_session_id len
    let sid_off_in_body = body.len();
    body.extend_from_slice(session_id);
    push_u16(&mut body, (ciphers.len() * 2) as u16);
    for &cs in ciphers {
        push_u16(&mut body, cs);
    }
    body.extend_from_slice(&[0x01, 0x00]); // legacy_compression_methods = [null]
    push_u16(&mut body, exts.len() as u16);
    body.extend_from_slice(&exts);

    let mut hs = Vec::with_capacity(4 + body.len());
    hs.push(HS_CLIENT_HELLO);
    let len = body.len();
    hs.push(((len >> 16) & 0xff) as u8);
    hs.push(((len >> 8) & 0xff) as u8);
    hs.push((len & 0xff) as u8);
    hs.extend_from_slice(&body);
    (hs, 4 + sid_off_in_body)
}
