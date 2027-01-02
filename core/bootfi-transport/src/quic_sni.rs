//! Full RFC 9000 / RFC 9001 (QUIC v1) and RFC 9369 (QUIC v2) Initial packet decryption
//! and TLS ClientHello SNI extraction for domain-based UDP/QUIC policy routing.
//!
//! Uses `ring` (already in the workspace) with zero additional crate dependencies.

use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM};
use ring::hkdf::{KeyType, Prk, Salt, HKDF_SHA256};

const QUIC_V1: u32 = 0x0000_0001;
const QUIC_V2: u32 = 0x6b33_43cf;

/// RFC 9001 Section 5.2 Initial Salt for QUIC v1.
const QUIC_V1_INITIAL_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

/// RFC 9369 Section 3.3.1 Initial Salt for QUIC v2.
const QUIC_V2_INITIAL_SALT: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];

/// Maximum CRYPTO reassembly buffer we accept from a single Initial datagram (DoS cap).
const MAX_CRYPTO_REASM_BYTES: usize = 16_384;

/// RFC 9000 Section 7.5 mandatory minimum out-of-order CRYPTO buffer size supported by QUIC servers.
pub const RFC9000_MIN_CRYPTO_BUFFER_BYTES: usize = 4096;

fn encode_quic_varint(val: u64, out: &mut Vec<u8>) -> Option<()> {
    if val < 64 {
        out.push(val as u8);
        Some(())
    } else if val < 16_384 {
        let v = (val as u16) | 0x4000;
        out.extend_from_slice(&v.to_be_bytes());
        Some(())
    } else if val < 1_073_741_824 {
        let v = (val as u32) | 0x8000_0000;
        out.extend_from_slice(&v.to_be_bytes());
        Some(())
    } else {
        None
    }
}

/// Scans decrypted QUIC Initial plaintext returning `(max_crypto_end, trailing_padding_bytes)`.
fn scan_initial_crypto_and_padding(plaintext: &[u8]) -> Option<(usize, usize)> {
    let mut pos = 0usize;
    let mut max_crypto_end = 0usize;
    let mut last_non_padding_end = 0usize;
    while pos < plaintext.len() {
        let frame_type = read_quic_varint(plaintext, &mut pos)?;
        match frame_type {
            0x00 => {
                // PADDING: do not advance `last_non_padding_end`.
            }
            0x01 => {
                last_non_padding_end = pos;
            }
            0x02 | 0x03 => {
                let _largest = read_quic_varint(plaintext, &mut pos)?;
                let _delay = read_quic_varint(plaintext, &mut pos)?;
                let range_count = read_quic_varint(plaintext, &mut pos)?;
                if range_count > 64 {
                    return None;
                }
                let _first_range = read_quic_varint(plaintext, &mut pos)?;
                for _ in 0..range_count {
                    let _gap = read_quic_varint(plaintext, &mut pos)?;
                    let _ack_range = read_quic_varint(plaintext, &mut pos)?;
                }
                if frame_type == 0x03 {
                    let _ect0 = read_quic_varint(plaintext, &mut pos)?;
                    let _ect1 = read_quic_varint(plaintext, &mut pos)?;
                    let _ecn_ce = read_quic_varint(plaintext, &mut pos)?;
                }
                last_non_padding_end = pos;
            }
            0x06 => {
                let offset = usize::try_from(read_quic_varint(plaintext, &mut pos)?).ok()?;
                let len = usize::try_from(read_quic_varint(plaintext, &mut pos)?).ok()?;
                let end = offset.checked_add(len)?;
                if end > MAX_CRYPTO_REASM_BYTES || plaintext.len().checked_sub(pos)? < len {
                    return None;
                }
                pos += len;
                if end > max_crypto_end {
                    max_crypto_end = end;
                }
                last_non_padding_end = pos;
            }
            _ => {
                // Preserve unknown frames untouched; no trailing padding after them.
                last_non_padding_end = plaintext.len();
                break;
            }
        }
    }
    let trailing_padding = plaintext.len().saturating_sub(last_non_padding_end);
    Some((max_crypto_end, trailing_padding))
}

/// Stage 4.2: Rewrites a QUIC v1/v2 Initial packet in-place by prepending a deterministic
/// high-offset fake `CRYPTO` frame (within the RFC 9000 §7.5 mandatory 4096-byte buffer limit)
/// before the real `CRYPTO` frame, preserving packet number, CIDs, token, and any trailing
/// coalesced packets (e.g. 0-RTT).
///
/// - Replaces trailing `PADDING` (`0x00`) bytes first so standard 1-packet Initials keep exact
///   length with zero MTU growth.
/// - For full packets without padding (e.g. 2-packet post-quantum Initial), enforces `mtu_cap`
///   and returns `None` rather than overflowing cellular/IPv6 MTU.
/// - Uses deterministic bytes derived from DCID so retransmitted Initial packets never carry
///   conflicting bytes at the same CRYPTO offset.
pub fn rewrite_quic_initial_with_fake_crypto(datagram: &[u8], mtu_cap: usize) -> Option<Vec<u8>> {
    if datagram.len() < 40 {
        return None;
    }
    let first = datagram[0];
    if (first & 0xC0) != 0xC0 {
        return None;
    }
    let version = u32::from_be_bytes([datagram[1], datagram[2], datagram[3], datagram[4]]);
    let pkt_type = (first >> 4) & 0x03;
    let is_initial = match version {
        QUIC_V1 => pkt_type == 0x00,
        QUIC_V2 => pkt_type == 0x01,
        _ => return None,
    };
    if !is_initial {
        return None;
    }

    let mut pos = 5usize;
    let dcid_len = usize::from(*datagram.get(pos)?);
    pos += 1;
    if dcid_len > 20 || datagram.len().checked_sub(pos)? < dcid_len {
        return None;
    }
    let dcid = &datagram[pos..pos + dcid_len];
    pos += dcid_len;

    let scid_len = usize::from(*datagram.get(pos)?);
    pos += 1;
    if scid_len > 20 || datagram.len().checked_sub(pos)? < scid_len {
        return None;
    }
    pos += scid_len;

    let token_len = usize::try_from(read_quic_varint(datagram, &mut pos)?).ok()?;
    if datagram.len().checked_sub(pos)? < token_len {
        return None;
    }
    pos += token_len;
    let payload_len_offset = pos;

    let payload_len = usize::try_from(read_quic_varint(datagram, &mut pos)?).ok()?;
    let pn_offset = pos;
    let packet_end = pn_offset.checked_add(payload_len)?;
    if packet_end > datagram.len() || payload_len < 20 {
        return None;
    }
    let trailing_coalesced = &datagram[packet_end..];

    let sample_start = pn_offset.checked_add(4)?;
    let sample_end = sample_start.checked_add(16)?;
    if sample_end > packet_end {
        return None;
    }
    let sample: &[u8; 16] = datagram[sample_start..sample_end].try_into().ok()?;

    let keys = derive_client_initial_keys(version, dcid)?;
    let hp_key = aead::quic::HeaderProtectionKey::new(&aead::quic::AES_128, &keys.hp).ok()?;
    let mask = hp_key.new_mask(sample).ok()?;

    let unmasked_first = first ^ (mask[0] & 0x0F);
    let pn_len = usize::from((unmasked_first & 0x03) + 1);
    if payload_len <= pn_len + 16 {
        return None;
    }

    let mut orig_header = datagram[..pn_offset + pn_len].to_vec();
    orig_header[0] = unmasked_first;
    let mut pn: u64 = 0;
    for i in 0..pn_len {
        orig_header[pn_offset + i] ^= mask[1 + i];
        pn = (pn << 8) | u64::from(orig_header[pn_offset + i]);
    }
    let pn_bytes = orig_header[pn_offset..pn_offset + pn_len].to_vec();

    let mut nonce_bytes = keys.iv;
    let pn_be = pn.to_be_bytes();
    for i in 0..8 {
        nonce_bytes[4 + i] ^= pn_be[i];
    }

    let mut ciphertext = datagram[pn_offset + pn_len..packet_end].to_vec();
    let unbound = UnboundKey::new(&AES_128_GCM, &keys.key).ok()?;
    let aead_key = LessSafeKey::new(unbound);
    let plaintext = aead_key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(orig_header.as_slice()),
            &mut ciphertext,
        )
        .ok()?;

    let (max_crypto_end, trailing_padding) = scan_initial_crypto_and_padding(plaintext)?;
    if max_crypto_end == 0 {
        return None;
    }

    // Choose a deterministic high offset within RFC 9000 §7.5 mandatory 4096-byte buffer.
    let fake_data = [
        dcid.first().copied().unwrap_or(0x42) ^ 0x5a,
        dcid.last().copied().unwrap_or(0x24) ^ 0xa5,
    ];
    let preferred_offset = (max_crypto_end + 128).max(2048);
    let fake_offset = if preferred_offset + fake_data.len() <= RFC9000_MIN_CRYPTO_BUFFER_BYTES {
        preferred_offset
    } else if max_crypto_end + 32 + fake_data.len() <= RFC9000_MIN_CRYPTO_BUFFER_BYTES {
        RFC9000_MIN_CRYPTO_BUFFER_BYTES - fake_data.len()
    } else {
        return None;
    };

    let mut fake_frame = Vec::with_capacity(8);
    fake_frame.push(0x06); // CRYPTO
    encode_quic_varint(fake_offset as u64, &mut fake_frame)?;
    encode_quic_varint(fake_data.len() as u64, &mut fake_frame)?;
    fake_frame.extend_from_slice(&fake_data);

    let strip_pad = trailing_padding.min(fake_frame.len());
    let keep_pt_len = plaintext.len().saturating_sub(strip_pad);
    let mut new_pt = Vec::with_capacity(fake_frame.len() + keep_pt_len);
    new_pt.extend_from_slice(&fake_frame);
    new_pt.extend_from_slice(&plaintext[..keep_pt_len]);

    let mut new_header = Vec::with_capacity(payload_len_offset + 4 + pn_len);
    new_header.push(unmasked_first);
    new_header.extend_from_slice(&datagram[1..payload_len_offset]);
    let new_payload_len = pn_len + new_pt.len() + 16;
    encode_quic_varint(new_payload_len as u64, &mut new_header)?;
    let new_pn_offset = new_header.len();
    new_header.extend_from_slice(&pn_bytes);

    let new_total_len = new_header.len() + new_pt.len() + 16 + trailing_coalesced.len();
    if new_total_len > datagram.len() && new_total_len > mtu_cap {
        // Packet grew (no trailing PADDING) and would exceed safe cellular/IPv6 MTU -> skip.
        return None;
    }

    aead_key
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(new_header.as_slice()),
            &mut new_pt,
        )
        .ok()?;

    let mut out = Vec::with_capacity(new_total_len);
    out.extend_from_slice(&new_header);
    out.extend_from_slice(&new_pt);

    let new_sample_start = new_pn_offset.checked_add(4)?;
    let new_sample_end = new_sample_start.checked_add(16)?;
    if new_sample_end > out.len() {
        return None;
    }
    let new_sample: [u8; 16] = out[new_sample_start..new_sample_end].try_into().ok()?;
    let new_mask = hp_key.new_mask(&new_sample).ok()?;
    out[0] ^= new_mask[0] & 0x0F;
    for i in 0..pn_len {
        out[new_pn_offset + i] ^= new_mask[1 + i];
    }
    out.extend_from_slice(trailing_coalesced);
    Some(out)
}

#[derive(Clone, Copy)]
struct FixedKeyLen(usize);

impl KeyType for FixedKeyLen {
    fn len(&self) -> usize {
        self.0
    }
}

fn hkdf_expand_label(prk: &Prk, label: &[u8], out: &mut [u8]) -> Option<()> {
    const PREFIX: &[u8] = b"tls13 ";
    let full_label_len = PREFIX.len().checked_add(label.len())?;
    if full_label_len > 255 || out.len() > usize::from(u16::MAX) {
        return None;
    }
    let len_bytes = (out.len() as u16).to_be_bytes();
    let label_len_byte = [full_label_len as u8];
    let context_len_byte = [0u8];
    let info: [&[u8]; 5] = [
        &len_bytes,
        &label_len_byte,
        PREFIX,
        label,
        &context_len_byte,
    ];
    let okm = prk.expand(&info, FixedKeyLen(out.len())).ok()?;
    okm.fill(out).ok()
}

struct QuicInitialKeys {
    key: [u8; 16],
    iv: [u8; 12],
    hp: [u8; 16],
}

fn derive_client_initial_keys(version: u32, dcid: &[u8]) -> Option<QuicInitialKeys> {
    let (salt_bytes, key_label, iv_label, hp_label): (&[u8], &[u8], &[u8], &[u8]) = match version {
        QUIC_V1 => (&QUIC_V1_INITIAL_SALT, b"quic key", b"quic iv", b"quic hp"),
        QUIC_V2 => (
            &QUIC_V2_INITIAL_SALT,
            b"quicv2 key",
            b"quicv2 iv",
            b"quicv2 hp",
        ),
        _ => return None,
    };

    let initial_secret = Salt::new(HKDF_SHA256, salt_bytes).extract(dcid);
    let mut client_secret_bytes = [0u8; 32];
    hkdf_expand_label(&initial_secret, b"client in", &mut client_secret_bytes)?;
    let client_prk = Prk::new_less_safe(HKDF_SHA256, &client_secret_bytes);

    let mut key = [0u8; 16];
    let mut iv = [0u8; 12];
    let mut hp = [0u8; 16];
    hkdf_expand_label(&client_prk, key_label, &mut key)?;
    hkdf_expand_label(&client_prk, iv_label, &mut iv)?;
    hkdf_expand_label(&client_prk, hp_label, &mut hp)?;

    Some(QuicInitialKeys { key, iv, hp })
}

fn read_quic_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let first = *buf.get(*pos)?;
    let len = 1usize << (first >> 6);
    if buf.len().checked_sub(*pos)? < len {
        return None;
    }
    let mut val = u64::from(first & 0x3F);
    for b in &buf[*pos + 1..*pos + len] {
        val = (val << 8) | u64::from(*b);
    }
    *pos += len;
    Some(val)
}

/// Decrypted QUIC Initial packet metadata and extracted SNI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuicInitialInfo {
    pub version: u32,
    pub sni: String,
}

/// Decrypts a QUIC v1 or v2 Initial UDP datagram (RFC 9001 / RFC 9369), reassembles
/// `CRYPTO` frames, and extracts the TLS `ClientHello` SNI hostname (lowercased).
///
/// Returns `None` for non-Initial packets, unsupported versions, corrupted tags, or
/// packets without a valid SNI extension.
pub fn extract_quic_initial_sni(datagram: &[u8]) -> Option<String> {
    inspect_quic_initial(datagram).map(|info| info.sni)
}

/// Full QUIC Initial inspection returning both QUIC version and extracted SNI.
pub fn inspect_quic_initial(datagram: &[u8]) -> Option<QuicInitialInfo> {
    // Minimum QUIC Initial header + 16-byte AEAD tag + sample.
    if datagram.len() < 40 {
        return None;
    }
    let first = datagram[0];
    // Long header (0x80) + Fixed bit (0x40).
    if (first & 0xC0) != 0xC0 {
        return None;
    }
    let version = u32::from_be_bytes([datagram[1], datagram[2], datagram[3], datagram[4]]);
    let pkt_type = (first >> 4) & 0x03;
    let is_initial = match version {
        QUIC_V1 => pkt_type == 0x00,
        QUIC_V2 => pkt_type == 0x01,
        _ => return None,
    };
    if !is_initial {
        return None;
    }

    let mut pos = 5usize;
    let dcid_len = usize::from(*datagram.get(pos)?);
    pos += 1;
    if dcid_len > 20 || datagram.len().checked_sub(pos)? < dcid_len {
        return None;
    }
    let dcid = &datagram[pos..pos + dcid_len];
    pos += dcid_len;

    let scid_len = usize::from(*datagram.get(pos)?);
    pos += 1;
    if scid_len > 20 || datagram.len().checked_sub(pos)? < scid_len {
        return None;
    }
    pos += scid_len;

    let token_len = usize::try_from(read_quic_varint(datagram, &mut pos)?).ok()?;
    if datagram.len().checked_sub(pos)? < token_len {
        return None;
    }
    pos += token_len;

    let payload_len = usize::try_from(read_quic_varint(datagram, &mut pos)?).ok()?;
    let pn_offset = pos;
    let packet_end = pn_offset.checked_add(payload_len)?;
    if packet_end > datagram.len() || payload_len < 20 {
        return None;
    }

    // Header protection sample starts 4 bytes after packet number start (RFC 9001 §5.4.2).
    let sample_start = pn_offset.checked_add(4)?;
    let sample_end = sample_start.checked_add(16)?;
    if sample_end > packet_end {
        return None;
    }
    let sample: &[u8; 16] = datagram[sample_start..sample_end].try_into().ok()?;

    let keys = derive_client_initial_keys(version, dcid)?;
    let hp_key = aead::quic::HeaderProtectionKey::new(&aead::quic::AES_128, &keys.hp).ok()?;
    let mask = hp_key.new_mask(sample).ok()?;

    let unmasked_first = first ^ (mask[0] & 0x0F);
    let pn_len = usize::from((unmasked_first & 0x03) + 1);
    if payload_len <= pn_len + 16 {
        return None;
    }

    let mut header = datagram[..pn_offset + pn_len].to_vec();
    header[0] = unmasked_first;
    let mut pn: u64 = 0;
    for i in 0..pn_len {
        header[pn_offset + i] ^= mask[1 + i];
        pn = (pn << 8) | u64::from(header[pn_offset + i]);
    }

    let mut nonce_bytes = keys.iv;
    let pn_be = pn.to_be_bytes();
    for i in 0..8 {
        nonce_bytes[4 + i] ^= pn_be[i];
    }

    let mut ciphertext = datagram[pn_offset + pn_len..packet_end].to_vec();
    let unbound = UnboundKey::new(&AES_128_GCM, &keys.key).ok()?;
    let aead_key = LessSafeKey::new(unbound);
    let plaintext = aead_key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(header.as_slice()),
            &mut ciphertext,
        )
        .ok()?;

    let crypto_stream = reassemble_crypto_frames(plaintext)?;
    let sni = extract_sni_from_tls_handshake(&crypto_stream)?;
    Some(QuicInitialInfo { version, sni })
}

fn reassemble_crypto_frames(plaintext: &[u8]) -> Option<Vec<u8>> {
    let mut fragments: Vec<(usize, &[u8])> = Vec::new();
    let mut pos = 0usize;
    let mut max_end = 0usize;

    while pos < plaintext.len() {
        let frame_type = read_quic_varint(plaintext, &mut pos)?;
        match frame_type {
            0x00 | 0x01 => {
                // PADDING or PING
            }
            0x02 | 0x03 => {
                // ACK frame: largest_acked, ack_delay, ack_range_count, first_ack_range, ...
                let _largest = read_quic_varint(plaintext, &mut pos)?;
                let _delay = read_quic_varint(plaintext, &mut pos)?;
                let range_count = read_quic_varint(plaintext, &mut pos)?;
                if range_count > 64 {
                    return None;
                }
                let _first_range = read_quic_varint(plaintext, &mut pos)?;
                for _ in 0..range_count {
                    let _gap = read_quic_varint(plaintext, &mut pos)?;
                    let _ack_range = read_quic_varint(plaintext, &mut pos)?;
                }
                if frame_type == 0x03 {
                    let _ect0 = read_quic_varint(plaintext, &mut pos)?;
                    let _ect1 = read_quic_varint(plaintext, &mut pos)?;
                    let _ecn_ce = read_quic_varint(plaintext, &mut pos)?;
                }
            }
            0x06 => {
                // CRYPTO frame
                let offset = usize::try_from(read_quic_varint(plaintext, &mut pos)?).ok()?;
                let len = usize::try_from(read_quic_varint(plaintext, &mut pos)?).ok()?;
                let end = offset.checked_add(len)?;
                if end > MAX_CRYPTO_REASM_BYTES || plaintext.len().checked_sub(pos)? < len {
                    return None;
                }
                if fragments.len() >= 64 {
                    return None;
                }
                fragments.push((offset, &plaintext[pos..pos + len]));
                pos += len;
                if end > max_end {
                    max_end = end;
                }
            }
            0x1c | 0x1d => {
                // CONNECTION_CLOSE: stop scanning frames
                break;
            }
            _ => {
                // Unknown frame in Initial packet; stop scanning safely.
                break;
            }
        }
    }

    if fragments.is_empty() || max_end == 0 {
        return None;
    }
    fragments.sort_by_key(|(offset, _)| *offset);
    let mut contiguous_end = 0usize;
    for &(offset, data) in &fragments {
        if offset > contiguous_end {
            break;
        }
        let end = offset.saturating_add(data.len());
        if end > contiguous_end {
            contiguous_end = end;
        }
    }
    if contiguous_end == 0 {
        return None;
    }
    let mut out = vec![0u8; contiguous_end];
    for (offset, data) in fragments {
        if offset >= contiguous_end {
            break;
        }
        let end = offset.saturating_add(data.len()).min(contiguous_end);
        out[offset..end].copy_from_slice(&data[..(end - offset)]);
    }
    Some(out)
}

/// Extracts lowercased SNI from a TLS Handshake message (`ClientHello`, type `0x01`)
/// carried inside a QUIC `CRYPTO` stream (no 5-byte TLS record header).
fn extract_sni_from_tls_handshake(hs: &[u8]) -> Option<String> {
    if hs.len() < 42 || hs[0] != 0x01 {
        return None;
    }
    let hs_len = (usize::from(hs[1]) << 16) | (usize::from(hs[2]) << 8) | usize::from(hs[3]);
    let body_end = (4 + hs_len).min(hs.len());
    // Skip handshake header (4) + client_version (2) + random (32) = 38
    let mut pos = 38usize;
    if pos >= body_end {
        return None;
    }
    // Session ID
    let sid_len = usize::from(*hs.get(pos)?);
    pos = pos.checked_add(1 + sid_len)?;
    // Cipher suites
    if pos + 2 > body_end {
        return None;
    }
    let cs_len = usize::from(u16::from_be_bytes([hs[pos], hs[pos + 1]]));
    pos = pos.checked_add(2 + cs_len)?;
    // Compression methods
    if pos >= body_end {
        return None;
    }
    let comp_len = usize::from(*hs.get(pos)?);
    pos = pos.checked_add(1 + comp_len)?;
    // Extensions length
    if pos + 2 > body_end {
        return None;
    }
    let ext_total = usize::from(u16::from_be_bytes([hs[pos], hs[pos + 1]]));
    pos += 2;
    let ext_end = (pos + ext_total).min(body_end);

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
        let ext_len = usize::from(u16::from_be_bytes([hs[pos + 2], hs[pos + 3]]));
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        if ext_type == 0x0000 && ext_len >= 5 {
            // server_name extension
            let list_len = usize::from(u16::from_be_bytes([hs[pos], hs[pos + 1]]));
            let mut sp = pos + 2;
            let list_end = (sp + list_len).min(pos + ext_len);
            while sp + 3 <= list_end {
                let name_type = hs[sp];
                let name_len = usize::from(u16::from_be_bytes([hs[sp + 1], hs[sp + 2]]));
                sp += 3;
                if sp + name_len > list_end {
                    break;
                }
                if name_type == 0x00 && name_len > 0 && name_len <= 253 {
                    let raw = std::str::from_utf8(&hs[sp..sp + name_len]).ok()?;
                    let cleaned = raw.trim_end_matches('.').to_ascii_lowercase();
                    if !cleaned.is_empty()
                        && rustls_pki_types::DnsName::try_from(cleaned.as_str()).is_ok()
                    {
                        return Some(cleaned);
                    }
                }
                sp += name_len;
            }
        }
        pos += ext_len;
    }
    None
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn encode_varint(val: u64, out: &mut Vec<u8>) {
        if val < 64 {
            out.push(val as u8);
        } else if val < 16_384 {
            let v = (val as u16) | 0x4000;
            out.extend_from_slice(&v.to_be_bytes());
        } else {
            let v = (val as u32) | 0x8000_0000;
            out.extend_from_slice(&v.to_be_bytes());
        }
    }

    fn build_tls_client_hello(sni: &str) -> Vec<u8> {
        let sni_bytes = sni.as_bytes();
        let mut sni_ext = Vec::new();
        let list_len = (sni_bytes.len() + 3) as u16;
        sni_ext.extend_from_slice(&list_len.to_be_bytes());
        sni_ext.push(0x00);
        sni_ext.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(sni_bytes);

        let mut exts = Vec::new();
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sni_ext);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy
        body.extend_from_slice(&[0x42u8; 32]); // random
        body.push(0x00); // session id len
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // 1 cipher suite
        body.extend_from_slice(&[0x01, 0x00]); // compression
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut hs = Vec::new();
        hs.push(0x01); // ClientHello
        let len = body.len();
        hs.push(((len >> 16) & 0xFF) as u8);
        hs.push(((len >> 8) & 0xFF) as u8);
        hs.push((len & 0xFF) as u8);
        hs.extend_from_slice(&body);
        hs
    }

    fn build_encrypted_quic_initial(
        version: u32,
        dcid: &[u8],
        sni: &str,
        split_crypto: bool,
    ) -> Vec<u8> {
        let ch = build_tls_client_hello(sni);
        let mut plaintext = Vec::new();
        if split_crypto && ch.len() > 20 {
            // Two out-of-order CRYPTO frames to verify defragmentation!
            let mid = ch.len() / 2;
            plaintext.push(0x06);
            encode_varint(mid as u64, &mut plaintext);
            encode_varint((ch.len() - mid) as u64, &mut plaintext);
            plaintext.extend_from_slice(&ch[mid..]);

            plaintext.push(0x00); // PADDING
            plaintext.push(0x06);
            encode_varint(0, &mut plaintext);
            encode_varint(mid as u64, &mut plaintext);
            plaintext.extend_from_slice(&ch[..mid]);
        } else {
            plaintext.push(0x06);
            encode_varint(0, &mut plaintext);
            encode_varint(ch.len() as u64, &mut plaintext);
            plaintext.extend_from_slice(&ch);
        }
        // Pad to at least 64 bytes
        while plaintext.len() < 64 {
            plaintext.push(0x00);
        }

        let keys = derive_client_initial_keys(version, dcid).expect("derive keys");
        let pn: u64 = 2;
        let pn_bytes = [0x00u8, 0x02u8]; // 2-byte packet number (pn_len = 2 -> low bits 0x01)
        let pkt_type_bits = if version == QUIC_V2 { 0x10 } else { 0x00 };
        let first_byte = 0xC0 | pkt_type_bits | ((pn_bytes.len() as u8) - 1);

        let mut header = Vec::new();
        header.push(first_byte);
        header.extend_from_slice(&version.to_be_bytes());
        header.push(dcid.len() as u8);
        header.extend_from_slice(dcid);
        header.push(0x00); // scid len
        header.push(0x00); // token len
        let payload_len = pn_bytes.len() + plaintext.len() + 16;
        encode_varint(payload_len as u64, &mut header);
        let pn_offset = header.len();
        header.extend_from_slice(&pn_bytes);

        let mut nonce_bytes = keys.iv;
        let pn_be = pn.to_be_bytes();
        for i in 0..8 {
            nonce_bytes[4 + i] ^= pn_be[i];
        }
        let aead_key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &keys.key).expect("key"));
        let mut ciphertext = plaintext;
        aead_key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::from(header.as_slice()),
                &mut ciphertext,
            )
            .expect("seal");

        let mut packet = header;
        packet.extend_from_slice(&ciphertext);

        // Apply header protection
        let sample: [u8; 16] = packet[pn_offset + 4..pn_offset + 20]
            .try_into()
            .expect("sample");
        let hp_key =
            aead::quic::HeaderProtectionKey::new(&aead::quic::AES_128, &keys.hp).expect("hp");
        let mask = hp_key.new_mask(&sample).expect("mask");
        packet[0] ^= mask[0] & 0x0F;
        for i in 0..pn_bytes.len() {
            packet[pn_offset + i] ^= mask[1 + i];
        }
        packet
    }

    #[test]
    fn decrypts_quic_v1_initial_and_extracts_sni() {
        let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let pkt = build_encrypted_quic_initial(QUIC_V1, &dcid, "YouTube.com", false);
        let info = inspect_quic_initial(&pkt).expect("decrypt v1");
        assert_eq!(info.version, QUIC_V1);
        assert_eq!(info.sni, "youtube.com");
    }

    #[test]
    fn decrypts_quic_v2_initial_with_fragmented_out_of_order_crypto_frames() {
        let dcid = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let pkt = build_encrypted_quic_initial(QUIC_V2, &dcid, "discord.com", true);
        let info = inspect_quic_initial(&pkt).expect("decrypt v2");
        assert_eq!(info.version, QUIC_V2);
        assert_eq!(info.sni, "discord.com");
    }

    #[test]
    fn rejects_corrupted_and_short_packets_safely() {
        assert!(extract_quic_initial_sni(&[]).is_none());
        assert!(extract_quic_initial_sni(&[0x40; 60]).is_none()); // short header
        let dcid = [1, 2, 3, 4, 5, 6, 7, 8];
        let mut pkt = build_encrypted_quic_initial(QUIC_V1, &dcid, "example.com", false);
        let last = pkt.len() - 1;
        pkt[last] ^= 0xFF; // corrupt GCM tag
        assert!(extract_quic_initial_sni(&pkt).is_none());
    }

    #[test]
    fn rejects_oversized_ack_ranges_gapped_crypto_and_malformed_sni() {
        // ACK frame with range_count = 65 must be rejected instead of desyncing offset.
        let mut ack_pt = vec![0x02, 0x01, 0x00];
        encode_varint(65, &mut ack_pt);
        ack_pt.push(0x00);
        assert!(reassemble_crypto_frames(&ack_pt).is_none());

        // Gapped CRYPTO frame starting at offset 10 (missing offset 0) must return None.
        let ch = build_tls_client_hello("example.com");
        let mut gap_start = vec![0x06, 0x0a];
        encode_varint(ch.len() as u64, &mut gap_start);
        gap_start.extend_from_slice(&ch);
        assert!(reassemble_crypto_frames(&gap_start).is_none());

        // Malformed SNI consisting solely of dots must fail DnsName validation.
        let bad_ch = build_tls_client_hello("...");
        assert!(extract_sni_from_tls_handshake(&bad_ch).is_none());
        let dash_ch = build_tls_client_hello("---");
        assert!(extract_sni_from_tls_handshake(&dash_ch).is_none());
    }

    #[test]
    fn rewrites_quic_initial_preserving_sni_length_coalesced_tail_and_mtu() {
        let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let mut pkt = build_encrypted_quic_initial(QUIC_V1, &dcid, "youtube.com", false);
        // Append a fake coalesced 0-RTT packet after the Initial packet.
        let coalesced_tail = [0xd5u8; 42];
        let initial_len = pkt.len();
        pkt.extend_from_slice(&coalesced_tail);

        let rewritten =
            rewrite_quic_initial_with_fake_crypto(&pkt, 1280).expect("rewrite v1 initial");
        // Coalesced tail is preserved verbatim at the end!
        assert_eq!(
            &rewritten[rewritten.len() - coalesced_tail.len()..],
            &coalesced_tail
        );
        // Rewritten packet still decrypts cleanly and yields the intact ClientHello SNI.
        let info = inspect_quic_initial(&rewritten).expect("decrypt rewritten");
        assert_eq!(info.version, QUIC_V1);
        assert_eq!(info.sni, "youtube.com");
        // Deterministic on identical input (retransmit safety).
        let rewritten2 =
            rewrite_quic_initial_with_fake_crypto(&pkt, 1280).expect("rewrite deterministic");
        assert_eq!(rewritten, rewritten2);
        // With plenty of padding, rewriting does not grow the packet length.
        let _ = initial_len;
        let big_padded = {
            let ch = build_tls_client_hello("discord.com");
            let mut pt = vec![0x06, 0x00];
            encode_varint(ch.len() as u64, &mut pt);
            pt.extend_from_slice(&ch);
            pt.resize(1100, 0x00); // trailing PADDING like real Chrome Initial
            let keys = derive_client_initial_keys(QUIC_V1, &dcid).unwrap();
            let pn_bytes = [0x00u8, 0x01u8];
            let mut hdr = vec![0xC1];
            hdr.extend_from_slice(&QUIC_V1.to_be_bytes());
            hdr.push(dcid.len() as u8);
            hdr.extend_from_slice(&dcid);
            hdr.push(0);
            hdr.push(0);
            encode_varint((pn_bytes.len() + pt.len() + 16) as u64, &mut hdr);
            let pn_off = hdr.len();
            hdr.extend_from_slice(&pn_bytes);
            let mut nonce = keys.iv;
            nonce[11] ^= 1;
            let aead = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &keys.key).unwrap());
            aead.seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(hdr.as_slice()),
                &mut pt,
            )
            .unwrap();
            let mut out = hdr;
            out.extend_from_slice(&pt);
            let sample: [u8; 16] = out[pn_off + 4..pn_off + 20].try_into().unwrap();
            let hp = aead::quic::HeaderProtectionKey::new(&aead::quic::AES_128, &keys.hp).unwrap();
            let mask = hp.new_mask(&sample).unwrap();
            out[0] ^= mask[0] & 0x0F;
            out[pn_off] ^= mask[1];
            out[pn_off + 1] ^= mask[2];
            out
        };
        let rw_padded =
            rewrite_quic_initial_with_fake_crypto(&big_padded, 1280).expect("rewrite padded");
        assert_eq!(
            rw_padded.len(),
            big_padded.len(),
            "padded Initial must not grow in size"
        );
        assert_eq!(inspect_quic_initial(&rw_padded).unwrap().sni, "discord.com");
    }
}
