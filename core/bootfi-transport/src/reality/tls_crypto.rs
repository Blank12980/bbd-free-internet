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
use ring::aead::{
    Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM, AES_256_GCM, CHACHA20_POLY1305,
};
use ring::digest::{self, SHA256, SHA384};
use ring::hkdf::{self, HKDF_SHA256, HKDF_SHA384};
use ring::hmac;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt};

use super::client_hello::*;

#[derive(Clone, Copy)]
pub(super) enum Tls13Cipher {
    Aes128GcmSha256,
    Aes256GcmSha384,
    ChaCha20Poly1305Sha256,
}

impl Tls13Cipher {
    pub(super) fn from_id(id: u16) -> Result<Self, TransportError> {
        match id {
            CS_AES_128_GCM_SHA256 => Ok(Self::Aes128GcmSha256),
            CS_AES_256_GCM_SHA384 => Ok(Self::Aes256GcmSha384),
            CS_CHACHA20_POLY1305_SHA256 => Ok(Self::ChaCha20Poly1305Sha256),
            _ => Err(TransportError::Protocol(format!(
                "unsupported TLS 1.3 cipher suite 0x{id:04x}"
            ))),
        }
    }

    pub(super) fn aead_alg(self) -> &'static ring::aead::Algorithm {
        match self {
            Self::Aes128GcmSha256 => &AES_128_GCM,
            Self::Aes256GcmSha384 => &AES_256_GCM,
            Self::ChaCha20Poly1305Sha256 => &CHACHA20_POLY1305,
        }
    }

    pub(super) fn hkdf_alg(self) -> hkdf::Algorithm {
        match self {
            Self::Aes256GcmSha384 => HKDF_SHA384,
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => HKDF_SHA256,
        }
    }

    pub(super) fn digest_alg(self) -> &'static digest::Algorithm {
        match self {
            Self::Aes256GcmSha384 => &SHA384,
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => &SHA256,
        }
    }

    pub(super) fn hash_len(self) -> usize {
        self.digest_alg().output_len()
    }

    pub(super) fn key_len(self) -> usize {
        self.aead_alg().key_len()
    }

    pub(super) fn hmac_alg(self) -> hmac::Algorithm {
        match self {
            Self::Aes256GcmSha384 => hmac::HMAC_SHA384,
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => hmac::HMAC_SHA256,
        }
    }
}

pub(super) struct HashLen(usize);
impl hkdf::KeyType for HashLen {
    fn len(&self) -> usize {
        self.0
    }
}

pub(super) fn hkdf_expand_label(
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

pub(super) fn derive_secret(
    cipher: Tls13Cipher,
    secret: &[u8],
    label: &[u8],
    transcript_hash: &[u8],
) -> Result<Vec<u8>, TransportError> {
    let prk = hkdf::Prk::new_less_safe(cipher.hkdf_alg(), secret);
    hkdf_expand_label(&prk, label, transcript_hash, cipher.hash_len())
}

pub(super) fn hkdf_extract(cipher: Tls13Cipher, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    let key = hmac::Key::new(cipher.hmac_alg(), salt);
    let tag = hmac::sign(&key, ikm);
    tag.as_ref().to_vec()
}

pub(super) struct TrafficKeys {
    pub(super) key: LessSafeKey,
    pub(super) iv: [u8; 12],
    pub(super) seq: u64,
}

impl TrafficKeys {
    pub(super) fn from_secret(cipher: Tls13Cipher, secret: &[u8]) -> Result<Self, TransportError> {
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

    pub(super) fn next_nonce(&mut self) -> Result<Nonce, TransportError> {
        let mut nonce = self.iv;
        let seq_bytes = self.seq.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= seq_bytes[i];
        }
        self.seq = self.seq.checked_add(1).ok_or_else(|| {
            TransportError::Protocol("TLS 1.3 record sequence number exhausted".to_string())
        })?;
        Ok(Nonce::assume_unique_for_key(nonce))
    }

    pub(super) fn encrypt_record(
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
        let nonce = self.next_nonce()?;
        self.key
            .seal_in_place_append_tag(nonce, Aad::from(aad_bytes), &mut buf)
            .map_err(|_| TransportError::Protocol("TLS 1.3 record encrypt failed".to_string()))?;
        let mut rec = Vec::with_capacity(5 + buf.len());
        rec.extend_from_slice(&aad_bytes);
        rec.extend_from_slice(&buf);
        Ok(rec)
    }

    pub(super) fn decrypt_record(
        &mut self,
        header: [u8; 5],
        ciphertext: &[u8],
    ) -> Result<(u8, Vec<u8>), TransportError> {
        if ciphertext.len() < 17 {
            return Err(TransportError::Protocol(
                "TLS 1.3 encrypted record truncated".to_string(),
            ));
        }
        let nonce = self.next_nonce()?;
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

pub(super) fn wrap_tls_record(rec_type: u8, payload: &[u8]) -> Vec<u8> {
    let mut rec = Vec::with_capacity(5 + payload.len());
    rec.push(rec_type);
    rec.push(0x03);
    rec.push(0x03);
    push_u16(&mut rec, payload.len() as u16);
    rec.extend_from_slice(payload);
    rec
}

pub(super) async fn read_tls_record<S: AsyncRead + Unpin>(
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

pub(super) const TLS13_HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

pub(super) fn parse_server_hello(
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

pub(super) fn parse_first_cert_der(hs_body: &[u8]) -> Option<Vec<u8>> {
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

pub(super) fn seal_reality_session_id(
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
