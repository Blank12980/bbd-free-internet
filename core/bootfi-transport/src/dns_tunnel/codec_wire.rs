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
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
use sha2::{Digest, Sha256};

pub(super) const B32_ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
pub(super) const FRAME_FLAG_FIN: u8 = 0x01;
pub(super) const FRAME_FLAG_POLL: u8 = 0x02;
pub(super) const STREAM_CHANNEL_CAPACITY: usize = 32;
pub(super) const AEAD_TAG_LEN: usize = 16;

/// Encodes bytes as lowercase unpadded RFC 4648 base32 (safe for DNS labels).
pub fn base32_encode_lower(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() * 8).div_ceil(5));
    let mut acc = 0u16;
    let mut bits = 0u8;
    for &b in data {
        acc = (acc << 8) | u16::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(B32_ALPHABET[((acc >> bits) & 0x1f) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(B32_ALPHABET[((acc << (5 - bits)) & 0x1f) as usize] as char);
    }
    out
}

/// Decodes lowercase/uppercase unpadded RFC 4648 base32.
pub fn base32_decode_lower(raw: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity((raw.len() * 5) / 8);
    let mut acc = 0u32;
    let mut bits = 0u8;
    for b in raw.bytes() {
        if b == b'=' {
            continue;
        }
        let val = match b.to_ascii_lowercase() {
            b'a'..=b'z' => b.to_ascii_lowercase() - b'a',
            b'2'..=b'7' => 26 + (b - b'2'),
            _ => return None,
        };
        acc = (acc << 5) | u32::from(val);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

/// Derives directional `ChaCha20-Poly1305` keys from an X25519 shared secret and 8-byte session ID.
pub fn derive_dns_tunnel_keys(
    shared_secret: &[u8; 32],
    sid: &[u8; 8],
) -> Result<([u8; 32], [u8; 32]), TransportError> {
    let mut up_hash = Sha256::new();
    up_hash.update(b"bootfi-dnst-up-v1");
    up_hash.update(shared_secret);
    up_hash.update(sid);
    let up_key: [u8; 32] = up_hash.finalize().into();

    let mut dn_hash = Sha256::new();
    dn_hash.update(b"bootfi-dnst-dn-v1");
    dn_hash.update(shared_secret);
    dn_hash.update(sid);
    let dn_key: [u8; 32] = dn_hash.finalize().into();
    Ok((up_key, dn_key))
}

pub(super) fn make_nonce(seq: u64, dir_byte: u8) -> Nonce {
    let mut bytes = [0u8; 12];
    bytes[0] = dir_byte;
    bytes[4..12].copy_from_slice(&seq.to_be_bytes());
    Nonce::assume_unique_for_key(bytes)
}

/// Encrypts `(seq, flags, payload)` using `ChaCha20-Poly1305` with sequence-bound nonce.
pub fn seal_dns_tunnel_frame(
    key_bytes: &[u8; 32],
    dir_byte: u8,
    seq: u64,
    flags: u8,
    payload: &[u8],
) -> Result<Vec<u8>, TransportError> {
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, key_bytes)
        .map_err(|_| TransportError::Protocol("DNS tunnel AEAD key init failed".to_string()))?;
    let key = LessSafeKey::new(unbound);
    let mut buf = Vec::with_capacity(1 + payload.len() + AEAD_TAG_LEN);
    buf.push(flags);
    buf.extend_from_slice(payload);
    key.seal_in_place_append_tag(make_nonce(seq, dir_byte), Aad::empty(), &mut buf)
        .map_err(|_| TransportError::Protocol("DNS tunnel AEAD seal failed".to_string()))?;
    Ok(buf)
}

/// Decrypts and authenticates a `ChaCha20-Poly1305` DNS tunnel frame.
pub fn open_dns_tunnel_frame(
    key_bytes: &[u8; 32],
    dir_byte: u8,
    seq: u64,
    ciphertext: &[u8],
) -> Result<(u8, Vec<u8>), TransportError> {
    if ciphertext.len() < 1 + AEAD_TAG_LEN {
        return Err(TransportError::Protocol(
            "DNS tunnel ciphertext truncated".to_string(),
        ));
    }
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, key_bytes)
        .map_err(|_| TransportError::Protocol("DNS tunnel AEAD key init failed".to_string()))?;
    let key = LessSafeKey::new(unbound);
    let mut buf = ciphertext.to_vec();
    let plain = key
        .open_in_place(make_nonce(seq, dir_byte), Aad::empty(), &mut buf)
        .map_err(|_| TransportError::Auth("DNS tunnel AEAD authentication failed".to_string()))?;
    Ok((plain[0], plain[1..].to_vec()))
}

/// Parameters for encoding an encrypted DNS tunnel uplink query.
pub struct DnsTunnelQuerySpec<'a> {
    pub tx_id: u16,
    pub zone: &'a str,
    pub sid: &'a [u8; 8],
    pub client_pub: Option<&'a [u8; 32]>,
    pub seq: u64,
    pub sealed: &'a [u8],
    pub max_label_bytes: u8,
    pub max_qname_bytes: u8,
    pub record_type: bootfi_model::DnsTunnelRecordType,
}

/// Encodes one encrypted uplink packet into an RFC 1035 query under `zone`.
/// Layout before base32: `client_pub(32, only seq==1) || sid(8) || seq(8) || sealed_frame`.
/// Enforces `max_label_bytes <= 63` and `max_qname_bytes <= 253`.
pub fn build_dns_tunnel_query_for_type(
    spec: DnsTunnelQuerySpec<'_>,
) -> Result<Vec<u8>, TransportError> {
    let DnsTunnelQuerySpec {
        tx_id,
        zone,
        sid,
        client_pub,
        seq,
        sealed,
        max_label_bytes,
        max_qname_bytes,
        record_type,
    } = spec;
    let clean_zone = zone.trim().trim_end_matches('.').to_ascii_lowercase();
    if clean_zone.is_empty() {
        return Err(TransportError::InvalidConfig(
            "DNS tunnel zone must not be empty".to_string(),
        ));
    }
    let mut raw = Vec::with_capacity(32 + 8 + 8 + sealed.len());
    raw.push(if client_pub.is_some() { 1 } else { 0 });
    if let Some(pk) = client_pub {
        raw.extend_from_slice(pk);
    }
    raw.extend_from_slice(sid);
    raw.extend_from_slice(&seq.to_be_bytes());
    raw.extend_from_slice(sealed);

    let b32 = base32_encode_lower(&raw);
    let lbl_cap = usize::from(max_label_bytes.clamp(16, 63));
    let qname_cap = usize::from(max_qname_bytes.clamp(64, 253));

    let mut labels: Vec<String> = b32
        .as_bytes()
        .chunks(lbl_cap)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect();
    for zl in clean_zone.split('.') {
        if zl.is_empty() || zl.len() > 63 {
            return Err(TransportError::InvalidConfig(format!(
                "invalid DNS tunnel zone label length: {}",
                zl.len()
            )));
        }
        labels.push(zl.to_string());
    }
    let qname = labels.join(".");
    if qname.len() > qname_cap || qname.len() > 253 {
        return Err(TransportError::InvalidConfig(format!(
            "DNS tunnel QNAME length {} exceeds limit {qname_cap}",
            qname.len()
        )));
    }

    let mut pkt = Vec::with_capacity(12 + qname.len() + 6);
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00]); // RD=1
    pkt.extend_from_slice(&[0x00, 0x01]); // QDCOUNT=1
    pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for lbl in &labels {
        pkt.push(lbl.len() as u8);
        pkt.extend_from_slice(lbl.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&dns_tunnel_record_type_code(record_type).to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
    Ok(pkt)
}

pub fn build_dns_tunnel_query(mut spec: DnsTunnelQuerySpec<'_>) -> Result<Vec<u8>, TransportError> {
    spec.record_type = bootfi_model::DnsTunnelRecordType::Txt;
    build_dns_tunnel_query_for_type(spec)
}

/// Extracts and concatenates base32 TXT character-strings from the first `IN TXT` answer RR.
pub fn extract_dns_txt_payload(packet: &[u8]) -> Option<Vec<u8>> {
    if packet.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    if ancount == 0 {
        return None;
    }
    let mut off = 12usize;
    for _ in 0..qdcount {
        while off < packet.len() {
            let l = packet[off];
            if l == 0 {
                off += 1;
                break;
            }
            if (l & 0xc0) == 0xc0 {
                off += 2;
                break;
            }
            off += 1 + usize::from(l);
        }
        off += 4;
    }
    if off >= packet.len() {
        return None;
    }
    for _ in 0..ancount {
        while off < packet.len() {
            let l = packet[off];
            if l == 0 {
                off += 1;
                break;
            }
            if (l & 0xc0) == 0xc0 {
                off += 2;
                break;
            }
            off += 1 + usize::from(l);
        }
        if off + 10 > packet.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([packet[off], packet[off + 1]]);
        let rdlen = u16::from_be_bytes([packet[off + 8], packet[off + 9]]) as usize;
        off += 10;
        if off + rdlen > packet.len() {
            return None;
        }
        if rtype == 16 {
            let mut end = off;
            let limit = off + rdlen;
            let mut txt = String::new();
            while end < limit {
                let slen = usize::from(packet[end]);
                end += 1;
                if end + slen > limit {
                    return None;
                }
                txt.push_str(std::str::from_utf8(&packet[end..end + slen]).ok()?);
                end += slen;
            }
            return base32_decode_lower(&txt);
        }
        off += rdlen;
    }
    None
}

/// Returns the DNS RRType wire code for `DnsTunnelRecordType`.
pub fn dns_tunnel_record_type_code(rt: bootfi_model::DnsTunnelRecordType) -> u16 {
    match rt {
        bootfi_model::DnsTunnelRecordType::Txt => 16,
        bootfi_model::DnsTunnelRecordType::HttpsSvc => 65,
        bootfi_model::DnsTunnelRecordType::Aaaa => 28,
    }
}

/// Extracts tunnel downlink payload from TXT (16), HTTPS/SVCB (65), or AAAA (28) answer records.
pub fn extract_dns_tunnel_record_payload(
    packet: &[u8],
    record_type: bootfi_model::DnsTunnelRecordType,
) -> Option<Vec<u8>> {
    if matches!(record_type, bootfi_model::DnsTunnelRecordType::Txt) {
        return extract_dns_txt_payload(packet);
    }
    if packet.len() < 12 {
        return None;
    }
    let want = dns_tunnel_record_type_code(record_type);
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    let mut off = 12usize;
    for _ in 0..qdcount {
        while off < packet.len() {
            let len = usize::from(packet[off]);
            if len == 0 {
                off += 1;
                break;
            }
            if (len & 0xc0) == 0xc0 {
                off += 2;
                break;
            }
            off += 1 + len;
        }
        off += 4;
    }
    let mut raw = Vec::new();
    for _ in 0..ancount {
        while off < packet.len() {
            let len = usize::from(packet[off]);
            if len == 0 {
                off += 1;
                break;
            }
            if (len & 0xc0) == 0xc0 {
                off += 2;
                break;
            }
            off += 1 + len;
        }
        if off + 10 > packet.len() {
            break;
        }
        let rtype = u16::from_be_bytes([packet[off], packet[off + 1]]);
        let rdlen = u16::from_be_bytes([packet[off + 8], packet[off + 9]]) as usize;
        off += 10;
        if off + rdlen > packet.len() {
            break;
        }
        if rtype == want {
            match record_type {
                bootfi_model::DnsTunnelRecordType::HttpsSvc if rdlen > 3 => {
                    // Skip SvcPriority(2) + TargetName (handling compression pointers),
                    // then extract SvcParam key=65280 value bytes.
                    let rd_end = off + rdlen;
                    let mut p = off + 2;
                    while p < rd_end {
                        let lbl = packet[p];
                        if lbl == 0 {
                            p += 1;
                            break;
                        }
                        if (lbl & 0xc0) == 0xc0 {
                            p += 2;
                            break;
                        }
                        p = p.saturating_add(usize::from(lbl) + 1);
                    }
                    while p + 4 <= rd_end {
                        let key = u16::from_be_bytes([packet[p], packet[p + 1]]);
                        let vlen = u16::from_be_bytes([packet[p + 2], packet[p + 3]]) as usize;
                        p += 4;
                        if p + vlen > rd_end {
                            break;
                        }
                        if key == 65280 {
                            raw.extend_from_slice(&packet[p..p + vlen]);
                            break;
                        }
                        p += vlen;
                    }
                }
                bootfi_model::DnsTunnelRecordType::Aaaa if rdlen == 16 => {
                    raw.extend_from_slice(&packet[off..off + 16]);
                }
                _ => {}
            }
        }
        off += rdlen;
    }
    (!raw.is_empty()).then_some(raw)
}

/// Computes the max raw plaintext payload bytes fitting inside a single DNS tunnel query.
pub fn max_dns_tunnel_chunk_bytes(
    zone: &str,
    max_label_bytes: u8,
    max_qname_bytes: u8,
    include_pubkey: bool,
) -> usize {
    let qname_cap = usize::from(max_qname_bytes.clamp(64, 253));
    let zone_overhead = zone.trim().trim_end_matches('.').len() + 2;
    let lbl_cap = usize::from(max_label_bytes.clamp(16, 63));
    let usable_chars = qname_cap.saturating_sub(zone_overhead);
    let max_labels = (usable_chars / (lbl_cap + 1)).max(1);
    let b32_chars = usable_chars.saturating_sub(max_labels);
    let raw_bytes = (b32_chars * 5) / 8;
    let hdr = 1 + if include_pubkey { 32 } else { 0 } + 8 + 8 + 1 + AEAD_TAG_LEN;
    raw_bytes.saturating_sub(hdr)
}
