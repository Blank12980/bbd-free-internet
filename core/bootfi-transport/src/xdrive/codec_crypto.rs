//! Addressless HTTP/object-storage ring-buffer slot relay (`XDRIVE` pattern).
//!
//! Maps a bidirectional TCP tunnel onto HTTP `PUT` / `GET` / optional `DELETE` object slots
//! rotating modulo `slot_count`, using compact `BXD1` sequence-numbered envelopes to prevent
//! stale or duplicate slot replays.

use crate::error::TransportError;
use crate::wss_relay::encode_query_component;
use crate::xhttp::{parse_xhttp_relay_url, ParsedHttpRelayUrl};

pub(super) const XDRIVE_MAGIC: [u8; 4] = *b"BXD1";
pub(super) const XDRIVE_HEADER_LEN: usize = 4 + 8 + 1 + 4;
pub(super) const XDRIVE_FLAG_FIN: u8 = 0x01;
pub(super) const STREAM_CHANNEL_CAPACITY: usize = 32;

/// Encodes one ring-buffer slot frame (`BXD1` magic, sequence number, flags, length, payload).
pub fn encode_xdrive_frame(seq: u64, fin: bool, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(XDRIVE_HEADER_LEN + payload.len());
    out.extend_from_slice(&XDRIVE_MAGIC);
    out.extend_from_slice(&seq.to_be_bytes());
    out.push(if fin { XDRIVE_FLAG_FIN } else { 0 });
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Decoded `BXD1` ring-buffer slot frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XdriveFrame {
    pub seq: u64,
    pub fin: bool,
    pub payload: Vec<u8>,
}

/// Input bundle for `sign_s3_sigv4_headers`.
pub struct S3SigV4SignReq<'a> {
    pub method: &'a str,
    pub host: &'a str,
    pub canonical_uri: &'a str,
    pub canonical_query: &'a str,
    pub payload: &'a [u8],
    pub region: &'a str,
    pub access_key_id: &'a str,
    pub secret_access_key: &'a str,
    pub amz_date: &'a str,
}

/// Pure-Rust AWS Signature Version 4 (SigV4) signer using `ring::hmac::HMAC_SHA256` + `sha2::Sha256`.
/// Returns `(x-amz-content-sha256, x-amz-date, authorization)`.
pub fn sign_s3_sigv4_headers(req: S3SigV4SignReq<'_>) -> (String, String, String) {
    let S3SigV4SignReq {
        method,
        host,
        canonical_uri,
        canonical_query,
        payload,
        region,
        access_key_id,
        secret_access_key,
        amz_date,
    } = req;
    use ring::hmac;
    use sha2::{Digest, Sha256};

    fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
        let k = hmac::Key::new(hmac::HMAC_SHA256, key);
        let tag = hmac::sign(&k, data);
        let mut out = [0u8; 32];
        out.copy_from_slice(tag.as_ref());
        out
    }

    fn canonicalize_sigv4_query(raw: &str) -> String {
        let trimmed = raw.trim().trim_start_matches('?');
        if trimmed.is_empty() {
            return String::new();
        }
        let mut pairs: Vec<(String, String)> = trimmed
            .split('&')
            .filter(|part| !part.is_empty())
            .map(|part| {
                let (k, v) = part.split_once('=').unwrap_or((part, ""));
                (encode_query_component(k), encode_query_component(v))
            })
            .collect();
        pairs.sort();
        pairs
            .into_iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("&")
    }

    if amz_date.len() < 16
        || !amz_date.is_ascii()
        || !amz_date[..8].bytes().all(|b| b.is_ascii_digit())
    {
        return (String::new(), amz_date.to_string(), String::new());
    }
    let date_stamp = &amz_date[..8];
    let payload_hash = hex::encode(Sha256::digest(payload));
    let norm_query = canonicalize_sigv4_query(canonical_query);
    let canonical_headers =
        format!("host:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n");
    let signed_headers = "host;x-amz-content-sha256;x-amz-date";
    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{norm_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    );
    let scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let req_hash = hex::encode(Sha256::digest(canonical_request.as_bytes()));
    let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{req_hash}");

    let k_secret = format!("AWS4{secret_access_key}");
    let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let sig = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={access_key_id}/{scope}, SignedHeaders={signed_headers}, Signature={sig}"
    );
    (payload_hash, amz_date.to_string(), authorization)
}

/// Optional inner E2E AEAD seal (`X25519` shared secret -> `SHA-256` key -> `ChaCha20-Poly1305`).
pub fn seal_xdrive_e2e_payload(
    peer_pubkey: &[u8; 32],
    seq: u64,
    plaintext: &[u8],
) -> Result<Vec<u8>, TransportError> {
    use boringtun::x25519::{PublicKey, StaticSecret};
    use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
    use sha2::{Digest, Sha256};

    let (eph_pub, shared) = {
        let mut rng = rand::thread_rng();
        let sk = StaticSecret::random_from_rng(&mut rng);
        let pk = PublicKey::from(&sk).to_bytes();
        let sh = sk.diffie_hellman(&PublicKey::from(*peer_pubkey)).to_bytes();
        (pk, sh)
    };
    if shared == [0u8; 32] {
        return Err(TransportError::Auth(
            "XDRIVE low-order peer public key rejected".to_string(),
        ));
    }
    let mut h = Sha256::new();
    h.update(b"bootfi-xdrive-e2e-v1");
    h.update(shared);
    h.update(seq.to_be_bytes());
    let key_bytes: [u8; 32] = h.finalize().into();
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, &key_bytes)
        .map_err(|_| TransportError::Protocol("XDRIVE E2E key init failed".to_string()))?;
    let key = LessSafeKey::new(unbound);
    let mut nonce_b = [0u8; 12];
    nonce_b[4..12].copy_from_slice(&seq.to_be_bytes());
    let mut buf = plaintext.to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce_b),
        Aad::empty(),
        &mut buf,
    )
    .map_err(|_| TransportError::Protocol("XDRIVE E2E seal failed".to_string()))?;
    let mut out = Vec::with_capacity(32 + buf.len());
    out.extend_from_slice(&eph_pub);
    out.extend_from_slice(&buf);
    Ok(out)
}

/// Decodes an inner E2E AEAD payload produced by `seal_xdrive_e2e_payload`.
pub fn open_xdrive_e2e_payload(
    server_privkey: &[u8; 32],
    seq: u64,
    wire: &[u8],
) -> Result<Vec<u8>, TransportError> {
    use boringtun::x25519::{PublicKey, StaticSecret};
    use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
    use sha2::{Digest, Sha256};

    if wire.len() < 32 + 16 {
        return Err(TransportError::Protocol(
            "XDRIVE E2E payload truncated".to_string(),
        ));
    }
    let mut eph_pub = [0u8; 32];
    eph_pub.copy_from_slice(&wire[..32]);
    let sk = StaticSecret::from(*server_privkey);
    let shared = sk.diffie_hellman(&PublicKey::from(eph_pub)).to_bytes();
    if shared == [0u8; 32] {
        return Err(TransportError::Auth(
            "XDRIVE low-order ephemeral public key rejected".to_string(),
        ));
    }
    let mut h = Sha256::new();
    h.update(b"bootfi-xdrive-e2e-v1");
    h.update(shared);
    h.update(seq.to_be_bytes());
    let key_bytes: [u8; 32] = h.finalize().into();
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, &key_bytes)
        .map_err(|_| TransportError::Protocol("XDRIVE E2E key init failed".to_string()))?;
    let key = LessSafeKey::new(unbound);
    let mut nonce_b = [0u8; 12];
    nonce_b[4..12].copy_from_slice(&seq.to_be_bytes());
    let mut buf = wire[32..].to_vec();
    let plain = key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce_b),
            Aad::empty(),
            &mut buf,
        )
        .map_err(|_| TransportError::Protocol("XDRIVE E2E decrypt failed".to_string()))?;
    Ok(plain.to_vec())
}

/// Seals an inner E2E AEAD payload binding `sid`, direction (`dir`), `seq`, and `fin` into KDF and AAD.
pub fn seal_xdrive_e2e_payload_ctx(
    peer_pubkey: &[u8; 32],
    sid: &str,
    dir: &str,
    seq: u64,
    fin: bool,
    plaintext: &[u8],
) -> Result<Vec<u8>, TransportError> {
    use boringtun::x25519::{PublicKey, StaticSecret};
    use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
    use sha2::{Digest, Sha256};

    let (eph_pub, shared) = {
        let mut rng = rand::thread_rng();
        let sk = StaticSecret::random_from_rng(&mut rng);
        let pk = PublicKey::from(&sk).to_bytes();
        let sh = sk.diffie_hellman(&PublicKey::from(*peer_pubkey)).to_bytes();
        (pk, sh)
    };
    if shared == [0u8; 32] {
        return Err(TransportError::Auth(
            "XDRIVE low-order peer public key rejected".to_string(),
        ));
    }
    let mut h = Sha256::new();
    h.update(b"bootfi-xdrive-e2e-v2");
    h.update(shared);
    h.update(sid.as_bytes());
    h.update([0]);
    h.update(dir.as_bytes());
    h.update([0]);
    h.update(seq.to_be_bytes());
    h.update([u8::from(fin)]);
    let key_bytes: [u8; 32] = h.finalize().into();
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, &key_bytes)
        .map_err(|_| TransportError::Protocol("XDRIVE E2E key init failed".to_string()))?;
    let key = LessSafeKey::new(unbound);
    let mut nonce_b = [0u8; 12];
    nonce_b[4..12].copy_from_slice(&seq.to_be_bytes());
    let aad_str = format!("bxd2:{sid}:{dir}:{seq}:{}", u8::from(fin));
    let mut buf = plaintext.to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce_b),
        Aad::from(aad_str.as_bytes()),
        &mut buf,
    )
    .map_err(|_| TransportError::Protocol("XDRIVE E2E seal failed".to_string()))?;
    let mut out = Vec::with_capacity(32 + buf.len());
    out.extend_from_slice(&eph_pub);
    out.extend_from_slice(&buf);
    Ok(out)
}

/// Opens an inner E2E AEAD payload produced by `seal_xdrive_e2e_payload_ctx`.
pub fn open_xdrive_e2e_payload_ctx(
    server_privkey: &[u8; 32],
    sid: &str,
    dir: &str,
    seq: u64,
    fin: bool,
    wire: &[u8],
) -> Result<Vec<u8>, TransportError> {
    use boringtun::x25519::{PublicKey, StaticSecret};
    use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
    use sha2::{Digest, Sha256};

    if wire.len() < 32 + 16 {
        return Err(TransportError::Protocol(
            "XDRIVE E2E payload truncated".to_string(),
        ));
    }
    let mut eph_pub = [0u8; 32];
    eph_pub.copy_from_slice(&wire[..32]);
    let sk = StaticSecret::from(*server_privkey);
    let shared = sk.diffie_hellman(&PublicKey::from(eph_pub)).to_bytes();
    if shared == [0u8; 32] {
        return Err(TransportError::Auth(
            "XDRIVE low-order ephemeral public key rejected".to_string(),
        ));
    }
    let mut h = Sha256::new();
    h.update(b"bootfi-xdrive-e2e-v2");
    h.update(shared);
    h.update(sid.as_bytes());
    h.update([0]);
    h.update(dir.as_bytes());
    h.update([0]);
    h.update(seq.to_be_bytes());
    h.update([u8::from(fin)]);
    let key_bytes: [u8; 32] = h.finalize().into();
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, &key_bytes)
        .map_err(|_| TransportError::Protocol("XDRIVE E2E key init failed".to_string()))?;
    let key = LessSafeKey::new(unbound);
    let mut nonce_b = [0u8; 12];
    nonce_b[4..12].copy_from_slice(&seq.to_be_bytes());
    let aad_str = format!("bxd2:{sid}:{dir}:{seq}:{}", u8::from(fin));
    let mut buf = wire[32..].to_vec();
    let plain = key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce_b),
            Aad::from(aad_str.as_bytes()),
            &mut buf,
        )
        .map_err(|_| TransportError::Protocol("XDRIVE E2E decrypt failed".to_string()))?;
    Ok(plain.to_vec())
}

/// Decodes and bounds-checks a `BXD1` slot frame.
pub fn decode_xdrive_frame(
    raw: &[u8],
    max_payload_bytes: usize,
) -> Result<XdriveFrame, TransportError> {
    if raw.len() < XDRIVE_HEADER_LEN {
        return Err(TransportError::Protocol(
            "XDRIVE frame shorter than header".to_string(),
        ));
    }
    if raw[..4] != XDRIVE_MAGIC {
        return Err(TransportError::Protocol(
            "XDRIVE frame has invalid magic".to_string(),
        ));
    }
    let mut seq_bytes = [0u8; 8];
    seq_bytes.copy_from_slice(&raw[4..12]);
    let seq = u64::from_be_bytes(seq_bytes);
    let fin = (raw[12] & XDRIVE_FLAG_FIN) != 0;
    let mut len_bytes = [0u8; 4];
    len_bytes.copy_from_slice(&raw[13..17]);
    let payload_len = u32::from_be_bytes(len_bytes) as usize;
    let total_len = XDRIVE_HEADER_LEN
        .checked_add(payload_len)
        .ok_or_else(|| TransportError::Protocol("XDRIVE frame length overflow".to_string()))?;
    if payload_len > max_payload_bytes || total_len > raw.len() {
        return Err(TransportError::Protocol(
            "XDRIVE frame payload length out of bounds".to_string(),
        ));
    }
    Ok(XdriveFrame {
        seq,
        fin,
        payload: raw[XDRIVE_HEADER_LEN..total_len].to_vec(),
    })
}

/// Expands `{slot}`, `{dir}`, `{seq}`, and optional `{sid}` in an `XDRIVE` URL template and parses the result.
pub fn expand_xdrive_url_template(
    template: &str,
    dir: &str,
    slot: u64,
    seq: u64,
) -> Result<(ParsedHttpRelayUrl, String), TransportError> {
    expand_xdrive_url_template_with_sid(template, dir, slot, seq, "0")
}

/// Same as `expand_xdrive_url_template`, also substituting `{sid}` for multi-session S3 path keys.
pub fn expand_xdrive_url_template_with_sid(
    template: &str,
    dir: &str,
    slot: u64,
    seq: u64,
    sid: &str,
) -> Result<(ParsedHttpRelayUrl, String), TransportError> {
    let trimmed = template.trim();
    if !trimmed.contains("{slot}") {
        return Err(TransportError::InvalidConfig(
            "XDRIVE URL template must contain {slot}".to_string(),
        ));
    }
    let expanded = trimmed
        .replace("{slot}", &slot.to_string())
        .replace("{dir}", dir)
        .replace("{seq}", &seq.to_string())
        .replace("{sid}", sid);
    if expanded.contains('{') || expanded.contains('}') {
        return Err(TransportError::InvalidConfig(
            "XDRIVE URL template contains unsupported placeholder".to_string(),
        ));
    }
    let parsed = parse_xhttp_relay_url(&expanded)?;
    let query = expanded
        .split_once('?')
        .map(|(_, q)| q.split('#').next().unwrap_or(""))
        .filter(|q| !q.is_empty());
    let req_target = match query {
        Some(q) => format!("{}?{q}", parsed.base_path),
        None => parsed.base_path.clone(),
    };
    Ok((parsed, req_target))
}
