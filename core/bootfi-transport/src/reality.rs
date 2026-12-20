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
use rand::RngCore;
use ring::aead::{
    Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM, AES_256_GCM, CHACHA20_POLY1305,
};
use ring::digest::{self, Context as DigestContext, SHA256, SHA384};
use ring::hkdf::{self, HKDF_SHA256, HKDF_SHA384};
use ring::hmac;
use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

const TLS_REC_CHANGE_CIPHER_SPEC: u8 = 0x14;
const TLS_REC_ALERT: u8 = 0x15;
const TLS_REC_HANDSHAKE: u8 = 0x16;
const TLS_REC_APP_DATA: u8 = 0x17;

const HS_CLIENT_HELLO: u8 = 1;
const HS_SERVER_HELLO: u8 = 2;
const HS_NEW_SESSION_TICKET: u8 = 4;
const HS_ENCRYPTED_EXTENSIONS: u8 = 8;
const HS_CERTIFICATE: u8 = 11;
const HS_CERT_VERIFY: u8 = 15;
const HS_FINISHED: u8 = 20;

const CS_AES_128_GCM_SHA256: u16 = 0x1301;
const CS_AES_256_GCM_SHA384: u16 = 0x1302;
const CS_CHACHA20_POLY1305_SHA256: u16 = 0x1303;

const MAX_TLS_RECORD_PAYLOAD: usize = 16_384;
const MAX_TLS_RECORD_WIRE: usize = 18_432;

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

fn push_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn push_ext(out: &mut Vec<u8>, ext_type: u16, payload: &[u8]) {
    push_u16(out, ext_type);
    push_u16(out, payload.len() as u16);
    out.extend_from_slice(payload);
}

fn encode_sni_ext(server_name: &str) -> Vec<u8> {
    let h = server_name.as_bytes();
    let list_len = 3 + h.len();
    let mut out = Vec::with_capacity(2 + list_len);
    push_u16(&mut out, list_len as u16);
    out.push(0x00); // host_name
    push_u16(&mut out, h.len() as u16);
    out.extend_from_slice(h);
    out
}

fn encode_key_share_x25519(client_pub: &[u8; 32]) -> Vec<u8> {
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

#[derive(Clone, Copy)]
enum Tls13Cipher {
    Aes128GcmSha256,
    Aes256GcmSha384,
    ChaCha20Poly1305Sha256,
}

impl Tls13Cipher {
    fn from_id(id: u16) -> Result<Self, TransportError> {
        match id {
            CS_AES_128_GCM_SHA256 => Ok(Self::Aes128GcmSha256),
            CS_AES_256_GCM_SHA384 => Ok(Self::Aes256GcmSha384),
            CS_CHACHA20_POLY1305_SHA256 => Ok(Self::ChaCha20Poly1305Sha256),
            _ => Err(TransportError::Protocol(format!(
                "unsupported TLS 1.3 cipher suite 0x{id:04x}"
            ))),
        }
    }

    fn aead_alg(self) -> &'static ring::aead::Algorithm {
        match self {
            Self::Aes128GcmSha256 => &AES_128_GCM,
            Self::Aes256GcmSha384 => &AES_256_GCM,
            Self::ChaCha20Poly1305Sha256 => &CHACHA20_POLY1305,
        }
    }

    fn hkdf_alg(self) -> hkdf::Algorithm {
        match self {
            Self::Aes256GcmSha384 => HKDF_SHA384,
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => HKDF_SHA256,
        }
    }

    fn digest_alg(self) -> &'static digest::Algorithm {
        match self {
            Self::Aes256GcmSha384 => &SHA384,
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => &SHA256,
        }
    }

    fn hash_len(self) -> usize {
        self.digest_alg().output_len()
    }

    fn key_len(self) -> usize {
        self.aead_alg().key_len()
    }

    fn hmac_alg(self) -> hmac::Algorithm {
        match self {
            Self::Aes256GcmSha384 => hmac::HMAC_SHA384,
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => hmac::HMAC_SHA256,
        }
    }
}

struct HashLen(usize);
impl hkdf::KeyType for HashLen {
    fn len(&self) -> usize {
        self.0
    }
}

fn hkdf_expand_label(
    prk: &hkdf::Prk,
    label: &[u8],
    context: &[u8],
    out_len: usize,
) -> Result<Vec<u8>, TransportError> {
    let full_label_len = 6 + label.len();
    let mut info = Vec::with_capacity(2 + 1 + full_label_len + 1 + context.len());
    push_u16(&mut info, out_len as u16);
    info.push(full_label_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    let binding = [info.as_slice()];
    let okm = prk
        .expand(&binding, HashLen(out_len))
        .map_err(|_| TransportError::Protocol("TLS 1.3 HKDF expand failed".to_string()))?;
    let mut out = vec![0u8; out_len];
    okm.fill(&mut out)
        .map_err(|_| TransportError::Protocol("TLS 1.3 HKDF fill failed".to_string()))?;
    Ok(out)
}

fn derive_secret(
    cipher: Tls13Cipher,
    secret: &[u8],
    label: &[u8],
    transcript_hash: &[u8],
) -> Result<Vec<u8>, TransportError> {
    let prk = hkdf::Prk::new_less_safe(cipher.hkdf_alg(), secret);
    hkdf_expand_label(&prk, label, transcript_hash, cipher.hash_len())
}

fn hkdf_extract(cipher: Tls13Cipher, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    let key = hmac::Key::new(cipher.hmac_alg(), salt);
    let tag = hmac::sign(&key, ikm);
    tag.as_ref().to_vec()
}

struct TrafficKeys {
    key: LessSafeKey,
    iv: [u8; 12],
    seq: u64,
}

impl TrafficKeys {
    fn from_secret(cipher: Tls13Cipher, secret: &[u8]) -> Result<Self, TransportError> {
        let prk = hkdf::Prk::new_less_safe(cipher.hkdf_alg(), secret);
        let key_bytes = hkdf_expand_label(&prk, b"key", &[], cipher.key_len())?;
        let iv_bytes = hkdf_expand_label(&prk, b"iv", &[], 12)?;
        let unbound = UnboundKey::new(cipher.aead_alg(), &key_bytes)
            .map_err(|_| TransportError::Protocol("TLS 1.3 AEAD key init failed".to_string()))?;
        let mut iv = [0u8; 12];
        iv.copy_from_slice(&iv_bytes);
        Ok(Self {
            key: LessSafeKey::new(unbound),
            iv,
            seq: 0,
        })
    }

    fn next_nonce(&mut self) -> Nonce {
        let mut nonce = self.iv;
        let seq_bytes = self.seq.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= seq_bytes[i];
        }
        self.seq = self.seq.saturating_add(1);
        Nonce::assume_unique_for_key(nonce)
    }

    fn encrypt_record(
        &mut self,
        content_type: u8,
        plain: &[u8],
    ) -> Result<Vec<u8>, TransportError> {
        let mut buf = Vec::with_capacity(plain.len() + 1 + 16);
        buf.extend_from_slice(plain);
        buf.push(content_type);
        let wire_len = (buf.len() + 16) as u16;
        let aad_bytes = [
            TLS_REC_APP_DATA,
            0x03,
            0x03,
            (wire_len >> 8) as u8,
            wire_len as u8,
        ];
        let nonce = self.next_nonce();
        self.key
            .seal_in_place_append_tag(nonce, Aad::from(aad_bytes), &mut buf)
            .map_err(|_| TransportError::Protocol("TLS 1.3 record encrypt failed".to_string()))?;
        let mut rec = Vec::with_capacity(5 + buf.len());
        rec.extend_from_slice(&aad_bytes);
        rec.extend_from_slice(&buf);
        Ok(rec)
    }

    fn decrypt_record(
        &mut self,
        header: [u8; 5],
        ciphertext: &[u8],
    ) -> Result<(u8, Vec<u8>), TransportError> {
        if ciphertext.len() < 17 {
            return Err(TransportError::Protocol(
                "TLS 1.3 encrypted record truncated".to_string(),
            ));
        }
        let nonce = self.next_nonce();
        let mut buf = ciphertext.to_vec();
        let plain = self
            .key
            .open_in_place(nonce, Aad::from(header), &mut buf)
            .map_err(|_| TransportError::Protocol("TLS 1.3 record decrypt failed".to_string()))?;
        // Strip zero padding from the end to find the inner content type byte.
        let Some(pos) = plain.iter().rposition(|&b| b != 0) else {
            return Err(TransportError::Protocol(
                "TLS 1.3 decrypted record missing content type".to_string(),
            ));
        };
        let inner_type = plain[pos];
        let data = plain[..pos].to_vec();
        Ok((inner_type, data))
    }
}

fn wrap_tls_record(rec_type: u8, payload: &[u8]) -> Vec<u8> {
    let mut rec = Vec::with_capacity(5 + payload.len());
    rec.push(rec_type);
    rec.push(0x03);
    rec.push(0x03);
    push_u16(&mut rec, payload.len() as u16);
    rec.extend_from_slice(payload);
    rec
}

async fn read_tls_record<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<(u8, [u8; 5], Vec<u8>), TransportError> {
    let mut hdr = [0u8; 5];
    stream.read_exact(&mut hdr).await?;
    let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    if len > MAX_TLS_RECORD_WIRE {
        return Err(TransportError::Protocol(format!(
            "TLS record exceeded max length {len}"
        )));
    }
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).await?;
    Ok((hdr[0], hdr, body))
}

const TLS13_HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

fn parse_server_hello(
    hs: &[u8],
    expected_sid: &[u8; 32],
) -> Result<(u16, [u8; 32]), TransportError> {
    if hs.len() < 38 || hs[0] != HS_SERVER_HELLO {
        return Err(TransportError::Protocol(
            "expected TLS ServerHello".to_string(),
        ));
    }
    let body_len = (usize::from(hs[1]) << 16) | (usize::from(hs[2]) << 8) | usize::from(hs[3]);
    if 4 + body_len != hs.len() {
        return Err(TransportError::Protocol(
            "ServerHello length mismatch".to_string(),
        ));
    }
    if hs[6..38] == TLS13_HRR_RANDOM {
        return Err(TransportError::Protocol(
            "REALITY peer sent unsupported TLS 1.3 HelloRetryRequest".to_string(),
        ));
    }
    if hs.len() < 42 {
        return Err(TransportError::Protocol(
            "truncated ServerHello".to_string(),
        ));
    }
    let mut pos = 4 + 2 + 32; // type+len, legacy_version, random
    if pos >= hs.len() {
        return Err(TransportError::Protocol(
            "truncated ServerHello".to_string(),
        ));
    }
    let sid_len = usize::from(hs[pos]);
    pos += 1;
    if sid_len != 32 || pos + sid_len > hs.len() {
        return Err(TransportError::Protocol(
            "ServerHello legacy_session_id length mismatch".to_string(),
        ));
    }
    if &hs[pos..pos + 32] != expected_sid.as_slice() {
        return Err(TransportError::Protocol(
            "ServerHello legacy_session_id echo mismatch".to_string(),
        ));
    }
    pos += sid_len;
    if pos + 3 > hs.len() {
        return Err(TransportError::Protocol(
            "truncated ServerHello cipher".to_string(),
        ));
    }
    let cipher = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
    let compression = hs[pos + 2];
    if compression != 0 {
        return Err(TransportError::Protocol(
            "ServerHello non-null compression method".to_string(),
        ));
    }
    pos += 3; // cipher(2) + compression(1)
    if pos + 2 > hs.len() {
        return Err(TransportError::Protocol(
            "ServerHello missing extensions".to_string(),
        ));
    }
    let exts_len = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos += 2;
    let exts_end = pos + exts_len;
    if exts_end > hs.len() {
        return Err(TransportError::Protocol(
            "truncated ServerHello extensions".to_string(),
        ));
    }
    let mut server_pub: Option<[u8; 32]> = None;
    let mut got_tls13 = false;
    while pos + 4 <= exts_end {
        let etype = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
        let elen = u16::from_be_bytes([hs[pos + 2], hs[pos + 3]]) as usize;
        pos += 4;
        if pos + elen > exts_end {
            return Err(TransportError::Protocol(
                "truncated ServerHello ext".to_string(),
            ));
        }
        let edata = &hs[pos..pos + elen];
        pos += elen;
        if etype == 0x002b && edata == [0x03, 0x04] {
            got_tls13 = true;
        } else if etype == 0x0033 && edata.len() == 36 && edata[0..2] == [0x00, 0x1d] {
            let klen = u16::from_be_bytes([edata[2], edata[3]]) as usize;
            if klen == 32 {
                let mut pk = [0u8; 32];
                pk.copy_from_slice(&edata[4..36]);
                server_pub = Some(pk);
            }
        }
    }
    if !got_tls13 {
        return Err(TransportError::Protocol(
            "REALITY server did not negotiate TLS 1.3".to_string(),
        ));
    }
    let Some(pk) = server_pub else {
        return Err(TransportError::Protocol(
            "REALITY ServerHello missing X25519 key_share".to_string(),
        ));
    };
    Ok((cipher, pk))
}

/// Extracts an Ed25519 SubjectPublicKeyInfo (32 bytes) and X.509 signature bytes (64 bytes)
/// from a minimal DER-encoded Ed25519 certificate (OID `1.3.101.112` = `2b 65 70`).
pub(crate) fn extract_ed25519_cert_key_and_sig(cert_der: &[u8]) -> Option<([u8; 32], [u8; 64])> {
    const ED25519_OID: [u8; 5] = [0x06, 0x03, 0x2b, 0x65, 0x70];
    // Iterate all Ed25519 OID occurrences and accept only SPKI layout where
    // BIT STRING(len=33, unused=0, pubkey[32]) immediately follows (0..=2 bytes for SEQUENCE end).
    let mut pubkey_opt: Option<[u8; 32]> = None;
    let mut search_from = 0usize;
    while search_from + ED25519_OID.len() <= cert_der.len() {
        let Some(rel) = cert_der[search_from..]
            .windows(ED25519_OID.len())
            .position(|w| w == ED25519_OID)
        else {
            break;
        };
        let oid_end = search_from + rel + ED25519_OID.len();
        let after = &cert_der[oid_end..];
        let max_skip = after.len().min(3);
        let mut found = None;
        for skip in 0..max_skip {
            if after.len() >= skip + 35 && after[skip..skip + 3] == [0x03, 0x21, 0x00] {
                let mut pk = [0u8; 32];
                pk.copy_from_slice(&after[skip + 3..skip + 35]);
                found = Some(pk);
                break;
            }
        }
        if found.is_some() {
            pubkey_opt = found;
            break;
        }
        search_from = oid_end;
    }
    let pubkey = pubkey_opt?;

    // Signature sits at the end of the X.509 Certificate as BIT STRING 0x03 0x41 0x00 <64 bytes>.
    if cert_der.len() < 67 {
        return None;
    }
    let sig_hdr = &cert_der[cert_der.len() - 67..cert_der.len() - 64];
    if sig_hdr != [0x03, 0x41, 0x00] {
        return None;
    }
    let mut sig = [0u8; 64];
    sig.copy_from_slice(&cert_der[cert_der.len() - 64..]);
    Some((pubkey, sig))
}

fn parse_first_cert_der(hs_body: &[u8]) -> Option<Vec<u8>> {
    // TLS 1.3 Certificate: request_context(len+bytes), cert_list(u24 len), first cert_data(u24 len + bytes).
    if hs_body.is_empty() {
        return None;
    }
    let ctx_len = usize::from(hs_body[0]);
    let mut pos = 1 + ctx_len;
    if pos + 3 > hs_body.len() {
        return None;
    }
    let list_len = (usize::from(hs_body[pos]) << 16)
        | (usize::from(hs_body[pos + 1]) << 8)
        | usize::from(hs_body[pos + 2]);
    pos += 3;
    if list_len < 5 || pos + 3 > hs_body.len() {
        return None;
    }
    let cert_len = (usize::from(hs_body[pos]) << 16)
        | (usize::from(hs_body[pos + 1]) << 8)
        | usize::from(hs_body[pos + 2]);
    pos += 3;
    if pos + cert_len > hs_body.len() {
        return None;
    }
    Some(hs_body[pos..pos + cert_len].to_vec())
}

fn seal_reality_session_id(
    auth_key: &[u8; 32],
    nonce_12: &[u8],
    aad_client_hello_zeroed_sid: &[u8],
    short_id: &[u8; 8],
) -> Result<[u8; 32], TransportError> {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0);
    let mut plain = [0u8; 16];
    plain[0] = 1; // version 1.8.0-compatible header
    plain[1] = 8;
    plain[2] = 0;
    plain[3] = 0;
    plain[4..8].copy_from_slice(&ts.to_be_bytes());
    plain[8..16].copy_from_slice(short_id);

    let unbound = UnboundKey::new(&AES_256_GCM, auth_key)
        .map_err(|_| TransportError::Protocol("REALITY AES-256-GCM init failed".to_string()))?;
    let key = LessSafeKey::new(unbound);
    let mut buf = plain.to_vec();
    let nonce = Nonce::try_assume_unique_for_key(nonce_12)
        .map_err(|_| TransportError::Protocol("REALITY nonce length invalid".to_string()))?;
    key.seal_in_place_append_tag(nonce, Aad::from(aad_client_hello_zeroed_sid), &mut buf)
        .map_err(|_| TransportError::Protocol("REALITY session_id seal failed".to_string()))?;
    let mut sid = [0u8; 32];
    sid.copy_from_slice(&buf);
    Ok(sid)
}

/// Authenticated TLS 1.3 REALITY stream implementing `AsyncRead + AsyncWrite`.
pub struct RealityTlsStream<S> {
    io: S,
    read_keys: TrafficKeys,
    write_keys: TrafficKeys,
    read_plain: VecDeque<u8>,
    read_wire: Vec<u8>,
    write_wire: Vec<u8>,
    write_pos: usize,
    pending_app_bytes: usize,
    shutdown_sent: bool,
    eof: bool,
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for RealityTlsStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.write_pos < self.write_wire.len() {
            let _ = self.flush_pending(cx);
        }
        if !self.read_plain.is_empty() {
            let take = buf.remaining().min(self.read_plain.len());
            let (h, t) = self.read_plain.as_slices();
            let first = take.min(h.len());
            buf.put_slice(&h[..first]);
            if first < take {
                buf.put_slice(&t[..take - first]);
            }
            self.read_plain.drain(..take);
            return Poll::Ready(Ok(()));
        }
        if self.eof {
            return Poll::Ready(Ok(()));
        }
        loop {
            if self.read_wire.len() >= 5 {
                let hdr = [
                    self.read_wire[0],
                    self.read_wire[1],
                    self.read_wire[2],
                    self.read_wire[3],
                    self.read_wire[4],
                ];
                let rec_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
                if rec_len > MAX_TLS_RECORD_WIRE {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "REALITY TLS record too large",
                    )));
                }
                if self.read_wire.len() >= 5 + rec_len {
                    let body: Vec<u8> = self.read_wire.drain(..5 + rec_len).skip(5).collect();
                    if hdr[0] == TLS_REC_CHANGE_CIPHER_SPEC {
                        continue;
                    }
                    if hdr[0] != TLS_REC_APP_DATA {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("REALITY unexpected record type {}", hdr[0]),
                        )));
                    }
                    let (inner_type, plain) = match self.read_keys.decrypt_record(hdr, &body) {
                        Ok(v) => v,
                        Err(e) => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                e.to_string(),
                            )));
                        }
                    };
                    match inner_type {
                        TLS_REC_APP_DATA => {
                            if !plain.is_empty() {
                                let take = buf.remaining().min(plain.len());
                                buf.put_slice(&plain[..take]);
                                if take < plain.len() {
                                    self.read_plain.extend(&plain[take..]);
                                }
                                return Poll::Ready(Ok(()));
                            }
                        }
                        TLS_REC_HANDSHAKE => {
                            // Ignore post-handshake NewSessionTicket messages.
                            if plain.first().copied() == Some(HS_NEW_SESSION_TICKET) {
                                continue;
                            }
                        }
                        TLS_REC_ALERT => {
                            self.eof = true;
                            let desc = plain.get(1).copied().unwrap_or(0);
                            if plain.len() >= 2 && desc == 0 {
                                // RFC 8446 close_notify
                                return Poll::Ready(Ok(()));
                            }
                            let level = plain.first().copied().unwrap_or(2);
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::ConnectionAborted,
                                format!("REALITY TLS alert level={level} desc={desc}"),
                            )));
                        }
                        _ => {}
                    }
                    continue;
                }
            }

            let mut tmp = [0u8; 4096];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.io).poll_read(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        self.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    self.read_wire.extend_from_slice(filled);
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> RealityTlsStream<S> {
    fn flush_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_pos < self.write_wire.len() {
            match Pin::new(&mut self.io).poll_write(cx, &self.write_wire[self.write_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "REALITY stream closed during write",
                    )));
                }
                Poll::Ready(Ok(n)) => self.write_pos += n,
            }
        }
        self.write_wire.clear();
        self.write_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for RealityTlsStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.write_pos < self.write_wire.len() {
            match self.flush_pending(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    if self.pending_app_bytes > 0 {
                        let done = self.pending_app_bytes;
                        self.pending_app_bytes = 0;
                        return Poll::Ready(Ok(done));
                    }
                }
            }
        } else if self.pending_app_bytes > 0 {
            let done = self.pending_app_bytes;
            self.pending_app_bytes = 0;
            return Poll::Ready(Ok(done));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = buf.len().min(MAX_TLS_RECORD_PAYLOAD);
        let rec = match self
            .write_keys
            .encrypt_record(TLS_REC_APP_DATA, &buf[..take])
        {
            Ok(r) => r,
            Err(e) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    e.to_string(),
                )));
            }
        };
        self.write_wire = rec;
        self.write_pos = 0;
        match self.flush_pending(cx) {
            Poll::Pending => {
                self.pending_app_bytes = take;
                Poll::Pending
            }
            Poll::Ready(Ok(())) => Poll::Ready(Ok(take)),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.flush_pending(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.flush_pending(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        if !self.shutdown_sent {
            self.shutdown_sent = true;
            let alert = self
                .write_keys
                .encrypt_record(TLS_REC_ALERT, &[1, 0])
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
            self.write_wire = alert;
            self.write_pos = 0;
            match self.flush_pending(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// Performs an XTLS REALITY TLS 1.3 handshake over `io`, failing closed if the peer does not
/// prove possession of the pinned REALITY private key via its temporary Ed25519 certificate HMAC.
pub async fn connect_reality_stream<S>(
    mut io: S,
    params: &RealityParams,
    alpn: &[&[u8]],
    timeout: Duration,
) -> Result<RealityTlsStream<S>, TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    tokio::time::timeout(timeout, async {
        let (client_priv, client_pub, client_random) = {
            let mut rng = rand::thread_rng();
            let client_priv = StaticSecret::random_from_rng(&mut rng);
            let client_pub = PublicKey::from(&client_priv).to_bytes();
            let mut client_random = [0u8; 32];
            rng.fill_bytes(&mut client_random);
            (client_priv, client_pub, client_random)
        };

        let ecdh_auth = client_priv
            .diffie_hellman(&PublicKey::from(params.public_key))
            .to_bytes();
        if ecdh_auth == [0u8; 32] {
            return Err(TransportError::TlsCert(
                "REALITY low-order static public key rejected".to_string(),
            ));
        }
        let mut salt = [0u8; 20];
        salt.copy_from_slice(&client_random[..20]);
        let auth_key = derive_reality_auth_key(&ecdh_auth, &salt)?;

        let zero_sid = [0u8; 32];
        let (mut ch_hs, sid_off) = build_impersonated_client_hello(
            &params.server_name,
            &client_random,
            &zero_sid,
            &client_pub,
            alpn,
            params.fingerprint,
            params.sni_push_out,
        );
        let sealed_sid =
            seal_reality_session_id(&auth_key, &client_random[20..32], &ch_hs, &params.short_id)?;
        ch_hs[sid_off..sid_off + 32].copy_from_slice(&sealed_sid);

        // Emit ClientHello (split into 2 records when sni_push_out is enabled to guarantee first-record < MSS).
        if params.sni_push_out && ch_hs.len() > 1400 {
            let r1 = wrap_tls_record(TLS_REC_HANDSHAKE, &ch_hs[..1000]);
            let r2 = wrap_tls_record(TLS_REC_HANDSHAKE, &ch_hs[1000..]);
            io.write_all(&r1).await?;
            io.write_all(&r2).await?;
        } else {
            let rec = wrap_tls_record(TLS_REC_HANDSHAKE, &ch_hs);
            io.write_all(&rec).await?;
        }
        io.flush().await?;

        // Read ServerHello.
        let (sh_type, _, sh_hs) = read_tls_record(&mut io).await?;
        if sh_type == TLS_REC_ALERT {
            return Err(TransportError::Protocol(
                "REALITY peer sent TLS alert on ClientHello".to_string(),
            ));
        }
        if sh_type != TLS_REC_HANDSHAKE {
            return Err(TransportError::Protocol(
                "REALITY expected TLS ServerHello handshake record".to_string(),
            ));
        }
        let (cipher_id, server_pub) = parse_server_hello(&sh_hs, &sealed_sid)?;
        let cipher = Tls13Cipher::from_id(cipher_id)?;

        // TLS 1.3 handshake key schedule.
        let mut transcript = DigestContext::new(cipher.digest_alg());
        transcript.update(&ch_hs);
        transcript.update(&sh_hs);
        let ch_sh_hash = transcript.clone().finish();

        let zeros = vec![0u8; cipher.hash_len()];
        let early_secret = hkdf_extract(cipher, &zeros, &zeros);
        let empty_hash = digest::digest(cipher.digest_alg(), &[]);
        let derived_early = derive_secret(cipher, &early_secret, b"derived", empty_hash.as_ref())?;
        let hs_shared = client_priv
            .diffie_hellman(&PublicKey::from(server_pub))
            .to_bytes();
        if hs_shared == [0u8; 32] {
            return Err(TransportError::TlsCert(
                "REALITY low-order server ephemeral key_share rejected".to_string(),
            ));
        }
        let handshake_secret = hkdf_extract(cipher, &derived_early, &hs_shared);

        let c_hs_secret = derive_secret(
            cipher,
            &handshake_secret,
            b"c hs traffic",
            ch_sh_hash.as_ref(),
        )?;
        let s_hs_secret = derive_secret(
            cipher,
            &handshake_secret,
            b"s hs traffic",
            ch_sh_hash.as_ref(),
        )?;
        let mut s_hs_keys = TrafficKeys::from_secret(cipher, &s_hs_secret)?;
        let mut c_hs_keys = TrafficKeys::from_secret(cipher, &c_hs_secret)?;

        // Consume encrypted handshake flight: EE, Certificate, CertificateVerify, Finished.
        let mut hs_buf = Vec::new();
        let mut hs_records = 0usize;
        let mut cert_verified = false;
        let mut cert_verify_ok = false;
        let mut server_ed_pub: Option<[u8; 32]> = None;
        let mut server_finished_ok = false;

        while !server_finished_ok {
            hs_records += 1;
            if hs_records > 32 {
                return Err(TransportError::Protocol(
                    "REALITY exceeded max handshake record count".to_string(),
                ));
            }
            let (rtype, hdr, body) = read_tls_record(&mut io).await?;
            if rtype == TLS_REC_CHANGE_CIPHER_SPEC {
                continue;
            }
            if rtype == TLS_REC_ALERT {
                return Err(TransportError::Protocol(
                    "REALITY peer sent alert during handshake".to_string(),
                ));
            }
            if rtype != TLS_REC_APP_DATA {
                return Err(TransportError::Protocol(
                    "REALITY expected encrypted handshake record".to_string(),
                ));
            }
            let (inner_type, plain) = s_hs_keys.decrypt_record(hdr, &body)?;
            if inner_type == TLS_REC_ALERT {
                return Err(TransportError::Protocol(
                    "REALITY peer sent encrypted alert".to_string(),
                ));
            }
            if inner_type != TLS_REC_HANDSHAKE {
                continue;
            }
            if hs_buf.len().saturating_add(plain.len()) > 64 * 1024 {
                return Err(TransportError::Protocol(
                    "REALITY handshake buffer exceeded 64 KiB".to_string(),
                ));
            }
            hs_buf.extend_from_slice(&plain);

            while hs_buf.len() >= 4 {
                let msg_type = hs_buf[0];
                let msg_len = (usize::from(hs_buf[1]) << 16)
                    | (usize::from(hs_buf[2]) << 8)
                    | usize::from(hs_buf[3]);
                if hs_buf.len() < 4 + msg_len {
                    break;
                }
                let msg: Vec<u8> = hs_buf.drain(..4 + msg_len).collect();
                let msg_body = &msg[4..];
                match msg_type {
                    HS_ENCRYPTED_EXTENSIONS => {
                        transcript.update(&msg);
                    }
                    HS_CERT_VERIFY => {
                        let Some(ed_pub) = server_ed_pub else {
                            return Err(TransportError::TlsCert(
                                "REALITY CertificateVerify received before Certificate".to_string(),
                            ));
                        };
                        if msg_body.len() != 4 + 64 {
                            return Err(TransportError::TlsCert(
                                "REALITY CertificateVerify has invalid length".to_string(),
                            ));
                        }
                        let scheme = u16::from_be_bytes([msg_body[0], msg_body[1]]);
                        let sig_len = u16::from_be_bytes([msg_body[2], msg_body[3]]) as usize;
                        if scheme != 0x0807 || sig_len != 64 {
                            return Err(TransportError::TlsCert(
                                "REALITY CertificateVerify must use Ed25519 (0x0807)".to_string(),
                            ));
                        }
                        let pre_cv_hash = transcript.clone().finish();
                        let mut cv_content =
                            Vec::with_capacity(64 + 34 + pre_cv_hash.as_ref().len());
                        cv_content.extend_from_slice(&[0x20u8; 64]);
                        cv_content.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
                        cv_content.extend_from_slice(pre_cv_hash.as_ref());
                        let verifier = ring::signature::UnparsedPublicKey::new(
                            &ring::signature::ED25519,
                            &ed_pub,
                        );
                        if verifier.verify(&cv_content, &msg_body[4..]).is_err() {
                            return Err(TransportError::TlsCert(
                                "REALITY CertificateVerify Ed25519 signature invalid".to_string(),
                            ));
                        }
                        cert_verify_ok = true;
                        transcript.update(&msg);
                    }
                    HS_CERTIFICATE => {
                        let Some(cert_der) = parse_first_cert_der(msg_body) else {
                            return Err(TransportError::TlsCert(
                                "REALITY server returned malformed Certificate".to_string(),
                            ));
                        };
                        let Some((ed_pub, cert_sig)) = extract_ed25519_cert_key_and_sig(&cert_der)
                        else {
                            // Genuine cover-site cert (non-Ed25519 or wrong format) -> fail closed!
                            return Err(TransportError::TlsCert(
                                "REALITY rejected non-REALITY cover-site certificate".to_string(),
                            ));
                        };
                        if !verify_reality_cert_hmac(&auth_key, &ed_pub, &cert_sig) {
                            return Err(TransportError::TlsCert(
                                "REALITY temporary certificate HMAC mismatch".to_string(),
                            ));
                        }
                        server_ed_pub = Some(ed_pub);
                        cert_verified = true;
                        transcript.update(&msg);
                    }
                    HS_FINISHED => {
                        let pre_fin_hash = transcript.clone().finish();
                        let s_fin_prk = hkdf::Prk::new_less_safe(cipher.hkdf_alg(), &s_hs_secret);
                        let fin_key_bytes =
                            hkdf_expand_label(&s_fin_prk, b"finished", &[], cipher.hash_len())?;
                        let fin_key = hmac::Key::new(cipher.hmac_alg(), &fin_key_bytes);
                        if hmac::verify(&fin_key, pre_fin_hash.as_ref(), msg_body).is_err() {
                            return Err(TransportError::TlsCert(
                                "REALITY server Finished MAC invalid".to_string(),
                            ));
                        }
                        transcript.update(&msg);
                        server_finished_ok = true;
                    }
                    other => {
                        return Err(TransportError::Protocol(format!(
                            "REALITY unexpected handshake message {other}"
                        )));
                    }
                }
            }
        }

        if !cert_verified || !cert_verify_ok {
            return Err(TransportError::TlsCert(
                "REALITY handshake completed without verified certificate and CertificateVerify"
                    .to_string(),
            ));
        }

        let hs_done_hash = transcript.finish();

        // Derive master & application traffic secrets.
        let derived_hs = derive_secret(cipher, &handshake_secret, b"derived", empty_hash.as_ref())?;
        let master_secret = hkdf_extract(cipher, &derived_hs, &zeros);
        let c_app_secret = derive_secret(
            cipher,
            &master_secret,
            b"c ap traffic",
            hs_done_hash.as_ref(),
        )?;
        let s_app_secret = derive_secret(
            cipher,
            &master_secret,
            b"s ap traffic",
            hs_done_hash.as_ref(),
        )?;

        // Send Client Finished.
        let c_fin_prk = hkdf::Prk::new_less_safe(cipher.hkdf_alg(), &c_hs_secret);
        let c_fin_key_bytes = hkdf_expand_label(&c_fin_prk, b"finished", &[], cipher.hash_len())?;
        let c_fin_key = hmac::Key::new(cipher.hmac_alg(), &c_fin_key_bytes);
        let c_fin_tag = hmac::sign(&c_fin_key, hs_done_hash.as_ref());
        let mut c_fin_hs = Vec::with_capacity(4 + c_fin_tag.as_ref().len());
        c_fin_hs.push(HS_FINISHED);
        let flen = c_fin_tag.as_ref().len();
        c_fin_hs.push(0);
        c_fin_hs.push(0);
        c_fin_hs.push(flen as u8);
        c_fin_hs.extend_from_slice(c_fin_tag.as_ref());

        // Send TLS 1.3 middlebox-compatibility ChangeCipherSpec before Client Finished.
        io.write_all(&[TLS_REC_CHANGE_CIPHER_SPEC, 0x03, 0x03, 0x00, 0x01, 0x01])
            .await?;
        let c_fin_rec = c_hs_keys.encrypt_record(TLS_REC_HANDSHAKE, &c_fin_hs)?;
        io.write_all(&c_fin_rec).await?;
        io.flush().await?;

        Ok(RealityTlsStream {
            io,
            read_keys: TrafficKeys::from_secret(cipher, &s_app_secret)?,
            write_keys: TrafficKeys::from_secret(cipher, &c_app_secret)?,
            read_plain: VecDeque::new(),
            read_wire: Vec::new(),
            write_wire: Vec::new(),
            write_pos: 0,
            pending_app_bytes: 0,
            shutdown_sent: false,
            eof: false,
        })
    })
    .await
    .map_err(|_| TransportError::Timeout("REALITY TLS 1.3 handshake timed out".to_string()))?
}

#[cfg(test)]
mod tests {
    use super::*;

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
                let Ok(derived) = derive_secret(cipher, &early, b"derived", empty_hash.as_ref())
                else {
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
                cert_body.extend_from_slice(&[
                    0,
                    (cert_der.len() >> 8) as u8,
                    cert_der.len() as u8,
                ]);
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
                connect_reality_stream(client_io, &params, &[b"h2"], Duration::from_secs(2))
                    .await?;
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
}
