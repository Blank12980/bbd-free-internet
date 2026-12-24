use crate::cloudflare_edge::{
    discover_reachable_cloudflare_edge_with_ref, CLOUDFLARE_ALT_HTTPS_PORTS,
    CLOUDFLARE_ALT_HTTP_PORTS, CLOUDFLARE_EDGE_POOL,
};
use crate::dns::{build_dns_query, extract_dns_answers, resolve_dns_doh};
use crate::error::TransportError;
use crate::local_compat::{
    resolve_sni_override_mode, resolve_strategy, strategy_tcp_mss, strategy_tcp_window_clamp,
    DesyncFirstWriteStream, DesyncStrategy,
};
use crate::socket::{connect_tcp_protected_with_opts, SocketProtector};
use crate::tls::{connect_tls_stream, TlsClientProfile};
use bootfi_model::{is_private_or_lan_ip, LocalCompatProfile, TcpDesyncMode};
use parking_lot::Mutex;
use rand::RngCore;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::OnceLock;
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

// Clean-room FIPS-197 AES-256-CTR implementation for MTProto obfuscated2 framing.

#[rustfmt::skip]
const SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

const RCON: [u8; 8] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80];

#[inline]
fn xtime(x: u8) -> u8 {
    let shifted = x << 1;
    if (x & 0x80) != 0 {
        shifted ^ 0x1b
    } else {
        shifted
    }
}

fn expand_aes256_key(key: &[u8; 32]) -> [[u8; 16]; 15] {
    let mut w = [0u8; 240];
    w[..32].copy_from_slice(key);
    let mut bytes_generated = 32usize;
    let mut rcon_idx = 0usize;
    let mut tmp = [0u8; 4];

    while bytes_generated < 240 {
        tmp.copy_from_slice(&w[bytes_generated - 4..bytes_generated]);
        if bytes_generated % 32 == 0 {
            tmp.rotate_left(1);
            for b in &mut tmp {
                *b = SBOX[*b as usize];
            }
            tmp[0] ^= RCON[rcon_idx];
            rcon_idx += 1;
        } else if bytes_generated % 32 == 16 {
            for b in &mut tmp {
                *b = SBOX[*b as usize];
            }
        }
        for i in 0..4 {
            w[bytes_generated + i] = w[bytes_generated - 32 + i] ^ tmp[i];
        }
        bytes_generated += 4;
    }

    let mut round_keys = [[0u8; 16]; 15];
    for (rk_idx, rk) in round_keys.iter_mut().enumerate() {
        rk.copy_from_slice(&w[rk_idx * 16..(rk_idx + 1) * 16]);
    }
    round_keys
}

fn aes256_encrypt_block(round_keys: &[[u8; 16]; 15], input: &[u8; 16]) -> [u8; 16] {
    let mut state = *input;
    for (s, k) in state.iter_mut().zip(round_keys[0].iter()) {
        *s ^= *k;
    }

    for rk in &round_keys[1..14] {
        for s in &mut state {
            *s = SBOX[*s as usize];
        }
        // ShiftRows (column-major 4x4 state)
        let s1 = state[1];
        state[1] = state[5];
        state[5] = state[9];
        state[9] = state[13];
        state[13] = s1;

        let s2 = state[2];
        let s6 = state[6];
        state[2] = state[10];
        state[6] = state[14];
        state[10] = s2;
        state[14] = s6;

        let s15 = state[15];
        state[15] = state[11];
        state[11] = state[7];
        state[7] = state[3];
        state[3] = s15;

        // MixColumns
        for col in 0..4 {
            let i = col * 4;
            let a0 = state[i];
            let a1 = state[i + 1];
            let a2 = state[i + 2];
            let a3 = state[i + 3];
            let t = a0 ^ a1 ^ a2 ^ a3;
            state[i] ^= t ^ xtime(a0 ^ a1);
            state[i + 1] ^= t ^ xtime(a1 ^ a2);
            state[i + 2] ^= t ^ xtime(a2 ^ a3);
            state[i + 3] ^= t ^ xtime(a3 ^ a0);
        }

        for (s, k) in state.iter_mut().zip(rk.iter()) {
            *s ^= *k;
        }
    }

    // Final round (no MixColumns)
    for s in &mut state {
        *s = SBOX[*s as usize];
    }
    let s1 = state[1];
    state[1] = state[5];
    state[5] = state[9];
    state[9] = state[13];
    state[13] = s1;

    let s2 = state[2];
    let s6 = state[6];
    state[2] = state[10];
    state[6] = state[14];
    state[10] = s2;
    state[14] = s6;

    let s15 = state[15];
    state[15] = state[11];
    state[11] = state[7];
    state[7] = state[3];
    state[3] = s15;

    for (s, k) in state.iter_mut().zip(round_keys[14].iter()) {
        *s ^= *k;
    }
    state
}

/// Streaming AES-256-CTR cipher for clean-room MTProto obfuscated2 stream inspection.
#[derive(Debug, Clone)]
pub struct Aes256Ctr {
    round_keys: [[u8; 16]; 15],
    counter: [u8; 16],
    block_offset: usize,
    current_keystream: [u8; 16],
}

impl Aes256Ctr {
    pub fn new(key: &[u8; 32], iv: &[u8; 16]) -> Self {
        let round_keys = expand_aes256_key(key);
        Self {
            round_keys,
            counter: *iv,
            block_offset: 16,
            current_keystream: [0u8; 16],
        }
    }

    fn increment_counter(&mut self) {
        for byte in self.counter.iter_mut().rev() {
            let (next, overflow) = byte.overflowing_add(1);
            *byte = next;
            if !overflow {
                break;
            }
        }
    }

    pub fn keystream_bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        self.apply_keystream(&mut out);
        out
    }

    pub fn apply_keystream(&mut self, data: &mut [u8]) {
        for b in data.iter_mut() {
            if self.block_offset >= 16 {
                self.current_keystream = aes256_encrypt_block(&self.round_keys, &self.counter);
                self.increment_counter();
                self.block_offset = 0;
            }
            *b ^= self.current_keystream[self.block_offset];
            self.block_offset += 1;
        }
    }
}

/// Extracts embedded IPv4 from a well-known RFC 6052 NAT64 prefix (`64:ff9b::/96`).
pub fn extract_nat64_ipv4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    let segs = v6.segments();
    if segs[0] == 0x0064
        && segs[1] == 0xff9b
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0
        && segs[5] == 0
    {
        Some(Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        ))
    } else {
        None
    }
}

/// Returns true if `ip` falls inside Telegram's official DC IPv4 or IPv6 (including NAT64) allocations.
pub fn is_telegram_dc_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let val = u32::from(v4);
            let in_cidr = |base: [u8; 4], prefix: u32| -> bool {
                let mask = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
                (val & mask) == (u32::from(Ipv4Addr::from(base)) & mask)
            };
            in_cidr([149, 154, 160, 0], 20)
                || in_cidr([91, 108, 0, 0], 16)
                || in_cidr([91, 105, 192, 0], 23)
                || in_cidr([185, 76, 151, 0], 24)
                || v4 == Ipv4Addr::new(95, 161, 76, 100)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = extract_nat64_ipv4(v6) {
                return is_telegram_dc_ip(IpAddr::V4(v4));
            }
            let segs = v6.segments();
            // 2001:67c:4e8::/48, 2001:b28:f23c::/46 (f23c..=f23f), or 2a0a:f280:203::/48
            (segs[0] == 0x2001 && segs[1] == 0x067c && segs[2] == 0x04e8)
                || (segs[0] == 0x2001 && segs[1] == 0x0b28 && (segs[2] & 0xfffc) == 0xf23c)
                || (segs[0] == 0x2a0a && segs[1] == 0xf280 && segs[2] == 0x0203)
        }
    }
}

/// Maps well-known Telegram DC IPv4/IPv6/NAT64 addresses to `(dc_id, is_media)`.
pub fn telegram_ip_to_dc(ip: IpAddr) -> Option<(u8, bool)> {
    match ip {
        IpAddr::V4(v4) => match v4.octets() {
            // DC1
            [149, 154, 175, 50 | 51 | 53 | 54 | 55] => Some((1, false)),
            [149, 154, 175, 52] => Some((1, true)),
            // DC2 (including DC203 -> DC2 WebSocket routing)
            [149, 154, 167, 35 | 36 | 41 | 50 | 51 | 220] | [95, 161, 76, 100] => Some((2, false)),
            [149, 154, 167, 151 | 222 | 223] | [149, 154, 162, 123] => Some((2, true)),
            [91, 105, 192..=193, _] => Some((2, false)),
            // DC3
            [149, 154, 175, 100 | 101] => Some((3, false)),
            [149, 154, 175, 102] => Some((3, true)),
            // DC4
            [149, 154, 167, 91 | 92] => Some((4, false)),
            [149, 154, 164, 250]
            | [149, 154, 166, 120 | 121]
            | [149, 154, 167, 118]
            | [149, 154, 165, 111] => Some((4, true)),
            // DC5
            [91, 108, 56, 100 | 101 | 116 | 126 | 198] | [149, 154, 171, 5] => Some((5, false)),
            [91, 108, 56, 102 | 128 | 151] => Some((5, true)),
            // Broad /16 /20 fallbacks for secondary Telegram DC endpoints
            [149, 154, 172..=175, _] => Some((1, false)),
            [149, 154, 164..=167, _] => Some((4, false)),
            [91, 108, 56..=59, _] => Some((5, false)),
            [91, 108, 4..=15, _] => Some((4, false)),
            [91, 108, 16..=23, _] => Some((2, false)),
            _ => None,
        },
        IpAddr::V6(v6) => {
            if let Some(v4) = extract_nat64_ipv4(v6) {
                return telegram_ip_to_dc(IpAddr::V4(v4));
            }
            let segs = v6.segments();
            let is_media = matches!(segs[7], 0x000e | 0x000f);
            if segs[0] == 0x2001 && segs[1] == 0x067c && segs[2] == 0x04e8 {
                let dc = match segs[3] {
                    0xf001 => 1,
                    0xf002 => 2,
                    0xf003 => 3,
                    0xf004 => 4,
                    0xf005 => 5,
                    _ => 2,
                };
                return Some((dc, is_media));
            }
            if segs[0] == 0x2001 && segs[1] == 0x0b28 && (segs[2] & 0xfffc) == 0xf23c {
                let dc = match segs[3] {
                    0xf001 => 1,
                    0xf002 => 2,
                    0xf003 => 3,
                    0xf004 => 4,
                    0xf005 => 5,
                    _ => match segs[2] {
                        0xf23f => 5,
                        0xf23d => 1,
                        _ => 4,
                    },
                };
                return Some((dc, is_media));
            }
            if segs[0] == 0x2a0a && segs[1] == 0xf280 && segs[2] == 0x0203 {
                return Some((2, false));
            }
            None
        }
    }
}

/// Splits batched MTProto abridged messages into individual encrypted WebSocket payloads.
#[derive(Debug, Clone)]
pub struct MtprotoAbridgedSplitter {
    cipher: Aes256Ctr,
    remaining_in_msg: usize,
    pending_ext_hdr: [u8; 4],
    pending_ext_len: u8,
}

impl MtprotoAbridgedSplitter {
    fn from_keystream_post_init(key: &[u8; 32], iv: &[u8; 16]) -> Self {
        let mut cipher = Aes256Ctr::new(key, iv);
        let _ = cipher.keystream_bytes(64);
        Self {
            cipher,
            remaining_in_msg: 0,
            pending_ext_hdr: [0u8; 4],
            pending_ext_len: 0,
        }
    }

    pub fn split_chunk(&mut self, chunk: &[u8]) -> Vec<Vec<u8>> {
        if chunk.is_empty() {
            return Vec::new();
        }
        let mut plain = chunk.to_vec();
        self.cipher.apply_keystream(&mut plain);

        let mut boundaries = Vec::new();
        let mut pos = 0usize;

        while pos < plain.len() {
            if self.remaining_in_msg > 0 {
                let take = self.remaining_in_msg.min(plain.len() - pos);
                pos += take;
                self.remaining_in_msg -= take;
                if self.remaining_in_msg == 0 {
                    boundaries.push(pos);
                }
                continue;
            }

            if self.pending_ext_len > 0 {
                let need = 4 - usize::from(self.pending_ext_len);
                let take = need.min(plain.len() - pos);
                let start = usize::from(self.pending_ext_len);
                self.pending_ext_hdr[start..start + take].copy_from_slice(&plain[pos..pos + take]);
                self.pending_ext_len += take as u8;
                pos += take;
                if self.pending_ext_len < 4 {
                    break;
                }
                self.pending_ext_len = 0;
                let msg_words = (self.pending_ext_hdr[1] as usize)
                    | ((self.pending_ext_hdr[2] as usize) << 8)
                    | ((self.pending_ext_hdr[3] as usize) << 16);
                let msg_len = msg_words * 4;
                if msg_len == 0 {
                    break;
                }
                let avail = plain.len() - pos;
                if avail >= msg_len {
                    pos += msg_len;
                    boundaries.push(pos);
                } else {
                    pos = plain.len();
                    self.remaining_in_msg = msg_len - avail;
                }
                continue;
            }

            // Bit 7 (0x80) is the MTProto Abridged Quick-ACK flag.
            let tag = plain[pos] & 0x7f;
            if tag == 0x7f {
                let avail_hdr = plain.len() - pos;
                if avail_hdr < 4 {
                    self.pending_ext_hdr[..avail_hdr].copy_from_slice(&plain[pos..]);
                    self.pending_ext_len = avail_hdr as u8;
                    break;
                }
                let msg_words = (plain[pos + 1] as usize)
                    | ((plain[pos + 2] as usize) << 8)
                    | ((plain[pos + 3] as usize) << 16);
                let msg_len = msg_words * 4;
                pos += 4;
                if msg_len == 0 {
                    break;
                }
                let avail = plain.len() - pos;
                if avail >= msg_len {
                    pos += msg_len;
                    boundaries.push(pos);
                } else {
                    pos = plain.len();
                    self.remaining_in_msg = msg_len - avail;
                }
            } else {
                let msg_len = (tag as usize) * 4;
                pos += 1;
                if msg_len == 0 {
                    break;
                }
                let avail = plain.len() - pos;
                if avail >= msg_len {
                    pos += msg_len;
                    boundaries.push(pos);
                } else {
                    pos = plain.len();
                    self.remaining_in_msg = msg_len - avail;
                }
            }
        }

        if boundaries.len() <= 1 && (boundaries.is_empty() || boundaries[0] == chunk.len()) {
            return vec![chunk.to_vec()];
        }

        let mut out = Vec::with_capacity(boundaries.len() + 1);
        let mut prev = 0usize;
        for b in boundaries {
            if b > prev && b <= chunk.len() {
                out.push(chunk[prev..b].to_vec());
                prev = b;
            }
        }
        if prev < chunk.len() {
            out.push(chunk[prev..].to_vec());
        }
        if out.is_empty() {
            out.push(chunk.to_vec());
        }
        out
    }
}

pub struct MtprotoInitInfo {
    pub dc_id: u8,
    pub is_media: bool,
    pub is_abridged: bool,
    pub patched_init: Vec<u8>,
    pub splitter: Option<MtprotoAbridgedSplitter>,
}

/// Detects an obfuscated2 MTProto 64-byte init packet, resolves `(dc_id, is_media)`, and ensures
/// bytes `[60..62]` encode `dc_id` so Telegram's WebSocket relay can route the session.
pub fn parse_and_patch_mtproto_init(initial: &[u8], dst_ip: IpAddr) -> Option<MtprotoInitInfo> {
    if initial.len() < 64 {
        return None;
    }
    // Reject standard TLS ClientHello or HTTP requests quickly.
    if (initial[0] == 0x16 && initial[1] == 0x03)
        || initial.starts_with(b"GET ")
        || initial.starts_with(b"POST ")
        || initial.starts_with(b"HEAD ")
    {
        return None;
    }

    let mut key = [0u8; 32];
    let mut iv = [0u8; 16];
    key.copy_from_slice(&initial[8..40]);
    iv.copy_from_slice(&initial[40..56]);

    let mut ks_cipher = Aes256Ctr::new(&key, &iv);
    let ks = ks_cipher.keystream_bytes(64);
    let mut dec = [0u8; 64];
    for i in 0..64 {
        dec[i] = initial[i] ^ ks[i];
    }

    let proto_tag = &dec[56..60];
    let is_abridged = proto_tag == [0xef, 0xef, 0xef, 0xef];
    let is_mtproto_tag = is_abridged
        || proto_tag == [0xee, 0xee, 0xee, 0xee]
        || proto_tag == [0xdd, 0xdd, 0xdd, 0xdd];
    if !is_mtproto_tag {
        return None;
    }

    let raw_dc = i16::from_le_bytes([dec[60], dec[61]]);
    let abs_dc = raw_dc.unsigned_abs();
    let (dc_id, is_media, needs_patch) = if (1..=5).contains(&abs_dc) {
        (abs_dc as u8, raw_dc < 0, false)
    } else if abs_dc == 203 {
        (2, raw_dc < 0, true)
    } else {
        let (mapped_dc, mapped_media) = telegram_ip_to_dc(dst_ip)?;
        (mapped_dc, mapped_media, true)
    };

    let mut patched_init = initial.to_vec();
    if needs_patch {
        let signed_dc: i16 = if is_media {
            -i16::from(dc_id)
        } else {
            i16::from(dc_id)
        };
        let le = signed_dc.to_le_bytes();
        patched_init[60] = ks[60] ^ le[0];
        patched_init[61] = ks[61] ^ le[1];
    }

    let splitter = if is_abridged {
        Some(MtprotoAbridgedSplitter::from_keystream_post_init(&key, &iv))
    } else {
        None
    };

    Some(MtprotoInitInfo {
        dc_id,
        is_media,
        is_abridged,
        patched_init,
        splitter,
    })
}

/// Verified Telegram DC2/DC4 WebSocket relay IP (matching `tg-ws-proxy`).
pub const TELEGRAM_WS_PRIMARY_GATEWAY_IP: Ipv4Addr = Ipv4Addr::new(149, 154, 167, 220);

fn builtin_ipv6_gateway(dc_id: u8) -> Option<IpAddr> {
    match dc_id {
        1 => Some(IpAddr::V6(Ipv6Addr::new(
            0x2001, 0x0b28, 0xf23d, 0xf001, 0, 0, 0, 0x000a,
        ))),
        2 => Some(IpAddr::V6(Ipv6Addr::new(
            0x2001, 0x067c, 0x04e8, 0xf002, 0, 0, 0, 0x000a,
        ))),
        3 => Some(IpAddr::V6(Ipv6Addr::new(
            0x2001, 0x0b28, 0xf23d, 0xf003, 0, 0, 0, 0x000a,
        ))),
        4 => Some(IpAddr::V6(Ipv6Addr::new(
            0x2001, 0x067c, 0x04e8, 0xf004, 0, 0, 0, 0x000a,
        ))),
        5 => Some(IpAddr::V6(Ipv6Addr::new(
            0x2001, 0x0b28, 0xf23f, 0xf005, 0, 0, 0, 0x000a,
        ))),
        _ => None,
    }
}

/// Returns ordered target IPs to dial for a Telegram WebSocket relay session,
/// honoring optional user `dc -> ip` overrides first, then verified DC1–DC5 edge relays
/// (plus DC IPv6 relay only when `dst_ip` is IPv6), then `dst_ip`.
pub fn candidate_gateway_ips_with_overrides(
    dc_id: u8,
    dst_ip: IpAddr,
    overrides: &BTreeMap<u8, String>,
) -> Vec<IpAddr> {
    let mut ips = Vec::with_capacity(6);
    if let Some(custom_ip) = overrides
        .get(&dc_id)
        .and_then(|s| s.trim().parse::<IpAddr>().ok())
        .filter(|ip| {
            !bootfi_model::is_private_or_lan_ip(*ip) || crate::wss_relay::allow_test_loopback(*ip)
        })
    {
        ips.push(custom_ip);
    }
    let builtins: &[IpAddr] = match dc_id {
        2 | 4 => &[
            IpAddr::V4(TELEGRAM_WS_PRIMARY_GATEWAY_IP),
            IpAddr::V4(Ipv4Addr::new(149, 154, 167, 99)),
            IpAddr::V4(Ipv4Addr::new(149, 154, 167, 41)),
            IpAddr::V4(Ipv4Addr::new(149, 154, 167, 91)),
            IpAddr::V4(Ipv4Addr::new(149, 154, 175, 205)),
            IpAddr::V4(Ipv4Addr::new(91, 108, 56, 130)),
            IpAddr::V4(Ipv4Addr::new(91, 108, 4, 5)),
            IpAddr::V4(Ipv4Addr::new(91, 108, 8, 5)),
            IpAddr::V4(Ipv4Addr::new(95, 161, 76, 100)),
        ],
        1 | 3 => &[
            IpAddr::V4(Ipv4Addr::new(149, 154, 174, 100)),
            IpAddr::V4(Ipv4Addr::new(149, 154, 175, 205)),
            IpAddr::V4(Ipv4Addr::new(149, 154, 167, 99)),
            IpAddr::V4(Ipv4Addr::new(149, 154, 175, 50)),
            IpAddr::V4(Ipv4Addr::new(91, 108, 4, 5)),
        ],
        5 => &[
            IpAddr::V4(Ipv4Addr::new(149, 154, 170, 100)),
            IpAddr::V4(Ipv4Addr::new(91, 108, 56, 130)),
            IpAddr::V4(Ipv4Addr::new(149, 154, 171, 5)),
            IpAddr::V4(Ipv4Addr::new(91, 108, 56, 100)),
        ],
        _ => &[],
    };
    for &ip in builtins {
        if !ips.contains(&ip) {
            ips.push(ip);
        }
    }
    if dst_ip.is_ipv6() {
        if let Some(v6_gw) = builtin_ipv6_gateway(dc_id) {
            if !ips.contains(&v6_gw) {
                ips.push(v6_gw);
            }
        }
    }
    if !ips.contains(&dst_ip) {
        ips.push(dst_ip);
    }
    ips
}

/// Returns ordered target IPs to dial for a Telegram WebSocket relay session,
/// prioritizing the reachable `149.154.167.220` gateway for DC2 and DC4 before `dst_ip`.
pub fn candidate_gateway_ips(dc_id: u8, dst_ip: IpAddr) -> Vec<IpAddr> {
    candidate_gateway_ips_with_overrides(dc_id, dst_ip, &BTreeMap::new())
}

#[derive(Debug, Default, Clone, Copy)]
struct WsFailState {
    failures: u8,
    cooldown_until: Option<Instant>,
}

type WsWinnerKey = (u64, u8, bool);

/// Cached winning transport route for `(net_gen, dc_id)` Telegram WS relay connections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsRouteWinner {
    Direct {
        gw_ip: IpAddr,
        strategy: Option<DesyncStrategy>,
    },
    CustomRelay {
        relay_ip: IpAddr,
        strategy: Option<DesyncStrategy>,
    },
    CfProxy {
        domain: String,
        edge_ip: IpAddr,
        port: u16,
        use_tls: bool,
        strategy: Option<DesyncStrategy>,
    },
}

/// Cooldown, direct-reachability, and winning-route cache for Telegram WebSocket handshakes per `(net_gen, dc_id)`.
/// Requires 2 consecutive failures before activating a short 20s cooldown.
#[derive(Debug, Default)]
pub struct TelegramWsFailCache {
    entries: Mutex<HashMap<(u64, u8, bool), WsFailState>>,
    winners: Mutex<HashMap<WsWinnerKey, WsRouteWinner>>,
    direct_blocked: Mutex<HashMap<u64, Instant>>,
}

impl TelegramWsFailCache {
    pub fn preferred_winner(&self, net_gen: u64, dc_id: u8, media: bool) -> Option<WsRouteWinner> {
        self.winners.lock().get(&(net_gen, dc_id, media)).cloned()
    }

    pub fn record_winner(&self, net_gen: u64, dc_id: u8, media: bool, winner: WsRouteWinner) {
        let mut guard = self.winners.lock();
        if guard.len() >= 64 {
            guard.clear();
        }
        guard.insert((net_gen, dc_id, media), winner);
    }

    pub fn clear_winner(&self, net_gen: u64, dc_id: u8, media: bool) {
        self.winners.lock().remove(&(net_gen, dc_id, media));
    }

    pub fn is_direct_blocked(&self, net_gen: u64) -> bool {
        let now = Instant::now();
        let mut guard = self.direct_blocked.lock();
        if let Some(&until) = guard.get(&net_gen) {
            if now < until {
                return true;
            }
            guard.remove(&net_gen);
        }
        false
    }

    pub fn mark_direct_blocked(&self, net_gen: u64, ttl: Duration) {
        let mut guard = self.direct_blocked.lock();
        if guard.len() >= 32 {
            let now = Instant::now();
            guard.retain(|_, &mut u| now < u);
        }
        guard.insert(net_gen, Instant::now() + ttl);
    }

    pub fn clear_direct_blocked(&self, net_gen: u64) {
        self.direct_blocked.lock().remove(&net_gen);
    }

    pub fn is_cooling_down(&self, net_gen: u64, dc_id: u8, is_media: bool) -> bool {
        let now = Instant::now();
        let mut guard = self.entries.lock();
        let key = (net_gen, dc_id, is_media);
        if let Some(state) = guard.get(&key) {
            if let Some(until) = state.cooldown_until {
                if now < until {
                    return true;
                }
                guard.remove(&key);
            }
        }
        false
    }

    pub fn record_failure(&self, net_gen: u64, dc_id: u8, is_media: bool) {
        let mut guard = self.entries.lock();
        if guard.len() > 128 {
            let now = Instant::now();
            guard.retain(|_, st| st.failures > 0 && st.cooldown_until.is_none_or(|u| now < u));
        }
        let entry = guard.entry((net_gen, dc_id, is_media)).or_default();
        entry.failures = entry.failures.saturating_add(1);
        if entry.failures >= 2 {
            entry.cooldown_until = Some(Instant::now() + Duration::from_secs(20));
        }
    }

    pub fn record_success(&self, net_gen: u64, dc_id: u8, is_media: bool) {
        self.entries.lock().remove(&(net_gen, dc_id, is_media));
    }

    pub fn clear(&self) {
        self.entries.lock().clear();
        self.winners.lock().clear();
        self.direct_blocked.lock().clear();
    }
}

pub enum MaybeDesyncStream {
    Plain(TcpStream),
    Desync(Box<DesyncFirstWriteStream>),
}

impl AsyncRead for MaybeDesyncStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Desync(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for MaybeDesyncStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Desync(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Desync(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Desync(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

pub enum WsTransportStream {
    Tls(Box<crate::TlsStream<MaybeDesyncStream>>),
    Plain(MaybeDesyncStream),
}

impl AsyncRead for WsTransportStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for WsTransportStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TelegramWsRelayEndpoint {
    pub use_tls: bool,
    pub host: String,
    pub port: u16,
    pub base_path: String,
}

/// Parses an optional Telegram WebSocket Relay URL (`wss://`, `https://`, `ws://`, `http://`, or `host[:port]`).
pub fn parse_telegram_ws_relay_url(raw: &str) -> Option<TelegramWsRelayEndpoint> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_whitespace() || b < 0x20) {
        return None;
    }
    let (use_tls, rest) = if let Some(idx) = trimmed.find("://") {
        let scheme = trimmed[..idx].to_ascii_lowercase();
        let tls = match scheme.as_str() {
            "wss" | "https" => true,
            "ws" | "http" => false,
            _ => return None,
        };
        (tls, &trimmed[idx + 3..])
    } else {
        (true, trimmed)
    };

    let (authority, path_raw) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if authority.is_empty() {
        return None;
    }

    let default_port = if use_tls { 443 } else { 80 };
    let (host, port) = if let Some(v6_tail) = authority.strip_prefix('[') {
        let end = v6_tail.find(']')?;
        let ip_part = &v6_tail[..end];
        if ip_part.parse::<Ipv6Addr>().is_err() {
            return None;
        }
        let port_tail = &v6_tail[end + 1..];
        let port = if let Some(p_str) = port_tail.strip_prefix(':') {
            p_str.parse::<u16>().ok().filter(|&p| p > 0)?
        } else if port_tail.is_empty() {
            default_port
        } else {
            return None;
        };
        (ip_part.to_string(), port)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        if h.is_empty() || h.contains(':') {
            return None;
        }
        let port = p_str.parse::<u16>().ok().filter(|&p| p > 0)?;
        (h.to_ascii_lowercase(), port)
    } else {
        if authority.contains(':') {
            return None;
        }
        (authority.to_ascii_lowercase(), default_port)
    };

    if !(host.contains('.') || host.parse::<IpAddr>().is_ok()) {
        return None;
    }

    let cleaned_path = path_raw.trim_end_matches('/');
    let base_path = if cleaned_path.is_empty() {
        "/apiws".to_string()
    } else if cleaned_path.starts_with('/') {
        cleaned_path.to_string()
    } else {
        format!("/{cleaned_path}")
    };

    Some(TelegramWsRelayEndpoint {
        use_tls,
        host,
        port,
        base_path,
    })
}

/// Builds a Cloudflare Worker / relay HTTP request target carrying `?dst=<kws_domain>`.
pub fn build_ws_relay_request_path(base_path: &str, target_domain: &str) -> String {
    let sep = if base_path.contains('?') { '&' } else { '?' };
    format!("{base_path}{sep}dst={target_domain}")
}

/// Incoming RFC 6455 WebSocket event yielded cancel-safely without triggering writes inside `select!`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TelegramWsEvent {
    Binary(Vec<u8>),
    Ping(Vec<u8>),
    Close(Vec<u8>),
    Eof,
}

enum WsUpgradeOutcome {
    Upgraded(Vec<u8>),
    RedirectHost(String),
}

fn parse_telegram_redirect_host(head: &str) -> Option<String> {
    for line in head.lines() {
        let lower = line.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("location:") {
            let raw = rest.trim();
            let without_scheme = raw
                .strip_prefix("https://")
                .or_else(|| raw.strip_prefix("wss://"))
                .or_else(|| raw.strip_prefix("http://"))?;
            let host_port = without_scheme.split('/').next()?.trim();
            let host = host_port.split(':').next()?.trim();
            if host.ends_with(".web.telegram.org") && !host.is_empty() {
                return Some(host.to_string());
            }
        }
    }
    None
}

const WS_ACCEPT_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Clean-room FIPS-180-4 SHA-1 used strictly for RFC 6455 `Sec-WebSocket-Accept` verification.
fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut msg = Vec::with_capacity((data.len() + 9 + 63) & !63);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let mut h0: u32 = 0x67452301;
    let mut h1: u32 = 0xEFCDAB89;
    let mut h2: u32 = 0x98BADCFE;
    let mut h3: u32 = 0x10325476;
    let mut h4: u32 = 0xC3D2E1F0;

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for (slot, word) in w.iter_mut().take(16).zip(chunk.chunks_exact(4)) {
            *slot = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

/// Computes the RFC 6455 `Sec-WebSocket-Accept` value for a given base64 `Sec-WebSocket-Key`.
pub fn compute_ws_accept_key(ws_key: &str) -> String {
    use base64::Engine as _;
    let concat = format!("{}{}", ws_key.trim(), WS_ACCEPT_GUID);
    let digest = sha1_digest(concat.as_bytes());
    base64::engine::general_purpose::STANDARD.encode(digest)
}

/// Validates RFC 6455 `101 Switching Protocols` headers (`Upgrade`, `Connection`, `Sec-WebSocket-Accept`)
/// to reject forged HTTP/80 captive portals and ISP block pages.
pub fn verify_ws_upgrade_headers(head: &str, expected_accept: &str) -> bool {
    let mut has_upgrade = false;
    let mut has_connection = false;
    let mut accept_ok = false;

    for line in head.lines().skip(1) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let lower_name = name.trim().to_ascii_lowercase();
        let trimmed_val = value.trim();
        match lower_name.as_str() {
            "upgrade" => {
                if trimmed_val.to_ascii_lowercase().contains("websocket") {
                    has_upgrade = true;
                }
            }
            "connection" => {
                if trimmed_val
                    .split(',')
                    .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
                {
                    has_connection = true;
                }
            }
            "sec-websocket-accept" if trimmed_val == expected_accept => {
                accept_ok = true;
            }
            _ => {}
        }
    }

    has_upgrade && has_connection && accept_ok
}

async fn send_ws_upgrade_handshake_with_opts<S>(
    stream: &mut S,
    host_header: &str,
    request_path: &str,
    target_domain_hdr: Option<&str>,
    include_telegram_origin: bool,
    timeout: Duration,
) -> Result<WsUpgradeOutcome, TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    use base64::Engine as _;
    let mut key_raw = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut key_raw);
    let ws_key = base64::engine::general_purpose::STANDARD.encode(key_raw);
    let expected_accept = compute_ws_accept_key(&ws_key);

    let extra_hdr = match target_domain_hdr {
        Some(dst) => format!("X-Target-Host: {dst}\r\n"),
        None => String::new(),
    };
    let origin_hdr = if include_telegram_origin {
        "Origin: https://web.telegram.org\r\nUser-Agent: Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36\r\n"
    } else {
        ""
    };
    let req = format!(
        "GET {request_path} HTTP/1.1\r\n\
         Host: {host_header}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {ws_key}\r\n\
         Sec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Protocol: binary\r\n\
         {origin_hdr}\
         {extra_hdr}\r\n"
    );

    let deadline = tokio::time::Instant::now() + timeout;
    let rem_write = deadline.saturating_duration_since(tokio::time::Instant::now());
    if rem_write.is_zero() {
        return Err(TransportError::Timeout(
            "WS upgrade timed out before write".to_string(),
        ));
    }
    tokio::time::timeout(rem_write, stream.write_all(req.as_bytes()))
        .await
        .map_err(|_| TransportError::Timeout("WS upgrade write timed out".to_string()))??;
    let rem_flush = deadline.saturating_duration_since(tokio::time::Instant::now());
    if rem_flush.is_zero() {
        return Err(TransportError::Timeout(
            "WS upgrade timed out before flush".to_string(),
        ));
    }
    tokio::time::timeout(rem_flush, stream.flush())
        .await
        .map_err(|_| TransportError::Timeout("WS upgrade flush timed out".to_string()))??;

    let mut raw = Vec::with_capacity(1024);
    let mut tmp = [0u8; 512];
    let split_pos = loop {
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if raw.len() >= 8192 {
            return Err(TransportError::Protocol(
                "WS upgrade response header too large".to_string(),
            ));
        }
        let rem_read = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem_read.is_zero() {
            return Err(TransportError::Timeout(
                "WS upgrade read timed out".to_string(),
            ));
        }
        let n = tokio::time::timeout(rem_read, stream.read(&mut tmp))
            .await
            .map_err(|_| TransportError::Timeout("WS upgrade read timed out".to_string()))??;
        if n == 0 {
            return Err(TransportError::Protocol(
                "EOF before WS upgrade completion".to_string(),
            ));
        }
        raw.extend_from_slice(&tmp[..n]);
    };

    let head = String::from_utf8_lossy(&raw[..split_pos]);
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    if status == 101 {
        if !verify_ws_upgrade_headers(&head, &expected_accept) {
            return Err(TransportError::Protocol(
                "Invalid WebSocket 101 Sec-WebSocket-Accept or Upgrade headers".to_string(),
            ));
        }
        return Ok(WsUpgradeOutcome::Upgraded(raw[split_pos + 4..].to_vec()));
    }
    if matches!(status, 301 | 302 | 303 | 307 | 308) {
        if let Some(redir_host) = parse_telegram_redirect_host(&head) {
            return Ok(WsUpgradeOutcome::RedirectHost(redir_host));
        }
    }
    Err(TransportError::Protocol(format!(
        "Telegram WS handshake returned HTTP {status}"
    )))
}

async fn send_ws_upgrade_handshake_with_path<S>(
    stream: &mut S,
    host_header: &str,
    request_path: &str,
    target_domain_hdr: Option<&str>,
    timeout: Duration,
) -> Result<WsUpgradeOutcome, TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    send_ws_upgrade_handshake_with_opts(
        stream,
        host_header,
        request_path,
        target_domain_hdr,
        true,
        timeout,
    )
    .await
}

async fn send_ws_upgrade_handshake<S>(
    tls: &mut crate::TlsStream<S>,
    domain: &str,
    timeout: Duration,
) -> Result<WsUpgradeOutcome, TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    send_ws_upgrade_handshake_with_opts(tls, domain, "/apiws", None, true, timeout).await
}

/// Probes a minimal RFC 6455 WebSocket upgrade without sending `Origin: https://web.telegram.org`.
pub async fn probe_telegram_ws_upgrade_minimal<S>(
    stream: &mut S,
    host_header: &str,
    request_path: &str,
    timeout: Duration,
) -> Result<(), TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    match send_ws_upgrade_handshake_with_opts(
        stream,
        host_header,
        request_path,
        None,
        false,
        timeout,
    )
    .await?
    {
        WsUpgradeOutcome::Upgraded(_) => Ok(()),
        WsUpgradeOutcome::RedirectHost(host) => Err(TransportError::Protocol(format!(
            "Telegram WS redirected to {host}"
        ))),
    }
}

/// End-to-end obfuscated2 MTProto `req_pq_multi#be7e8ef1` handshake probe payload.
pub struct MtprotoProbePayload {
    pub init: [u8; 64],
    pub request: [u8; 41],
    pub nonce: [u8; 16],
    pub decrypt_cipher: Aes256Ctr,
}

fn is_forbidden_obfuscated2_prefix(init: &[u8; 64]) -> bool {
    if init[0] == 0xef || init[4..8] == [0u8; 4] || (init[0] == 0x16 && init[1] == 0x03) {
        return true;
    }
    let head4: [u8; 4] = [init[0], init[1], init[2], init[3]];
    matches!(
        &head4,
        b"HEAD" | b"POST" | b"GET " | b"OPTI" | [0xee, 0xee, 0xee, 0xee] | [0xdd, 0xdd, 0xdd, 0xdd]
    )
}

/// Builds a fresh 64-byte obfuscated2 abridged init header, 41-byte encrypted `req_pq_multi`,
/// 16-byte nonce, and server->client AES-256-CTR decryptor cipher for DC routing verification.
pub fn build_mtproto_req_pq_multi_probe(dc_id: u8) -> MtprotoProbePayload {
    let mut rng = rand::thread_rng();
    let mut init = [0u8; 64];
    rng.fill_bytes(&mut init);
    while is_forbidden_obfuscated2_prefix(&init) {
        let mut head = [0u8; 8];
        rng.fill_bytes(&mut head);
        init[..8].copy_from_slice(&head);
    }

    init[56..60].copy_from_slice(&[0xef, 0xef, 0xef, 0xef]);
    let effective_dc = if (1..=5).contains(&dc_id) {
        i16::from(dc_id)
    } else {
        2
    };
    init[60..62].copy_from_slice(&effective_dc.to_le_bytes());

    let mut key = [0u8; 32];
    let mut iv = [0u8; 16];
    key.copy_from_slice(&init[8..40]);
    iv.copy_from_slice(&init[40..56]);
    let mut enc = Aes256Ctr::new(&key, &iv);

    let mut enc_init = init;
    enc.apply_keystream(&mut enc_init);
    init[56..64].copy_from_slice(&enc_init[56..64]);

    let mut rev = [0u8; 48];
    for i in 0..48 {
        rev[i] = init[55 - i];
    }
    let mut dec_key = [0u8; 32];
    let mut dec_iv = [0u8; 16];
    dec_key.copy_from_slice(&rev[..32]);
    dec_iv.copy_from_slice(&rev[32..48]);
    let decrypt_cipher = Aes256Ctr::new(&dec_key, &dec_iv);

    let mut nonce = [0u8; 16];
    rng.fill_bytes(&mut nonce);

    let unix_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_700_000_000);
    let msg_id = (unix_secs << 32) & !3u64;

    let mut request = [0u8; 41];
    request[0] = 0x0a; // Abridged length: 10 words = 40 bytes
    request[1..9].copy_from_slice(&0u64.to_le_bytes()); // auth_key_id = 0
    request[9..17].copy_from_slice(&msg_id.to_le_bytes());
    request[17..21].copy_from_slice(&20u32.to_le_bytes()); // message_data_length = 20
    request[21..25].copy_from_slice(&0xbe7e_8ef1u32.to_le_bytes()); // req_pq_multi#be7e8ef1
    request[25..41].copy_from_slice(&nonce);
    enc.apply_keystream(&mut request);

    MtprotoProbePayload {
        init,
        request,
        nonce,
        decrypt_cipher,
    }
}

/// Validates a decrypted MTProto abridged frame for `resPQ#05162463` matching `expected_nonce`.
/// Returns `Ok(false)` when additional bytes are still needed, `Ok(true)` on genuine `resPQ`,
/// or `Err` on transport errors or mismatched/forged frames.
pub fn parse_mtproto_abridged_res_pq(
    plain: &[u8],
    expected_nonce: &[u8; 16],
) -> Result<bool, TransportError> {
    if plain.is_empty() {
        return Ok(false);
    }
    let first = plain[0];
    let (hdr, len) = if (first & 0x7f) == 0x7f {
        if plain.len() < 4 {
            return Ok(false);
        }
        let words = (plain[1] as usize) | ((plain[2] as usize) << 8) | ((plain[3] as usize) << 16);
        (4usize, words * 4)
    } else {
        let words = (first & 0x7f) as usize;
        (1usize, words * 4)
    };
    if len == 0 || len > 65_536 {
        return Err(TransportError::Protocol(format!(
            "Invalid MTProto abridged frame length {len}"
        )));
    }
    if plain.len() < hdr + len {
        return Ok(false);
    }

    let msg = &plain[hdr..hdr + len];
    if msg.len() == 4 {
        let code = i32::from_le_bytes([msg[0], msg[1], msg[2], msg[3]]);
        return Err(TransportError::Protocol(format!(
            "MTProto transport error {code}"
        )));
    }
    if msg.len() < 40 {
        return Err(TransportError::Protocol(format!(
            "Unexpected short MTProto frame ({} bytes)",
            msg.len()
        )));
    }
    if msg[0..8] != [0u8; 8] {
        return Err(TransportError::Protocol(
            "MTProto resPQ response had non-zero auth_key_id".to_string(),
        ));
    }
    let msg_data_len = u32::from_le_bytes([msg[16], msg[17], msg[18], msg[19]]) as usize;
    if msg_data_len < 20 || 20 + msg_data_len > msg.len() {
        return Err(TransportError::Protocol(
            "Invalid MTProto unencrypted message_data_length".to_string(),
        ));
    }
    let constructor = u32::from_le_bytes([msg[20], msg[21], msg[22], msg[23]]);
    if constructor != 0x0516_2463 {
        return Err(TransportError::Protocol(format!(
            "Unexpected MTProto constructor 0x{constructor:08x}"
        )));
    }
    if &msg[24..40] != expected_nonce {
        return Err(TransportError::Protocol(
            "MTProto resPQ nonce mismatch".to_string(),
        ));
    }
    Ok(true)
}

/// Performs an end-to-end obfuscated2 MTProto `req_pq_multi -> resPQ` probe over a raw TCP stream.
pub async fn verify_mtproto_over_tcp<S>(
    stream: &mut S,
    dc_id: u8,
    timeout: Duration,
) -> Result<(), TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut probe = build_mtproto_req_pq_multi_probe(dc_id);
    let mut out = [0u8; 105];
    out[..64].copy_from_slice(&probe.init);
    out[64..].copy_from_slice(&probe.request);

    let deadline = tokio::time::Instant::now() + timeout;
    tokio::time::timeout(timeout, stream.write_all(&out))
        .await
        .map_err(|_| TransportError::Timeout("MTProto TCP write timed out".to_string()))??;
    tokio::time::timeout(timeout, stream.flush())
        .await
        .map_err(|_| TransportError::Timeout("MTProto TCP flush timed out".to_string()))??;

    let mut plain_buf = Vec::with_capacity(256);
    let mut tmp = [0u8; 512];
    loop {
        let now = tokio::time::Instant::now();
        let rem = deadline.saturating_duration_since(now);
        if rem.is_zero() {
            return Err(TransportError::Timeout(
                "Timed out waiting for MTProto resPQ over TCP".to_string(),
            ));
        }
        let n = tokio::time::timeout(rem, stream.read(&mut tmp))
            .await
            .map_err(|_| TransportError::Timeout("MTProto resPQ read timed out".to_string()))??;
        if n == 0 {
            return Err(TransportError::Protocol(
                "EOF before MTProto resPQ over TCP".to_string(),
            ));
        }
        probe.decrypt_cipher.apply_keystream(&mut tmp[..n]);
        plain_buf.extend_from_slice(&tmp[..n]);
        if parse_mtproto_abridged_res_pq(&plain_buf, &probe.nonce)? {
            return Ok(());
        }
    }
}

/// Performs an end-to-end obfuscated2 MTProto `req_pq_multi -> resPQ` probe over an upgraded
/// `TelegramWsStream` WebSocket connection.
pub async fn verify_mtproto_over_ws(
    ws: &mut TelegramWsStream,
    dc_id: u8,
    timeout: Duration,
) -> Result<(), TransportError> {
    let mut probe = build_mtproto_req_pq_multi_probe(dc_id);
    let deadline = tokio::time::Instant::now() + timeout;
    tokio::time::timeout(timeout, ws.send_binary(&probe.init))
        .await
        .map_err(|_| TransportError::Timeout("MTProto WS init send timed out".to_string()))??;
    tokio::time::timeout(timeout, ws.send_binary(&probe.request))
        .await
        .map_err(|_| {
            TransportError::Timeout("MTProto WS req_pq_multi send timed out".to_string())
        })??;

    let mut plain_buf = Vec::with_capacity(256);
    loop {
        let now = tokio::time::Instant::now();
        let rem = deadline.saturating_duration_since(now);
        if rem.is_zero() {
            return Err(TransportError::Timeout(
                "Timed out waiting for MTProto resPQ over WebSocket".to_string(),
            ));
        }
        match tokio::time::timeout(rem, ws.recv_event()).await {
            Ok(Ok(TelegramWsEvent::Binary(mut data))) => {
                probe.decrypt_cipher.apply_keystream(&mut data);
                plain_buf.extend_from_slice(&data);
                if parse_mtproto_abridged_res_pq(&plain_buf, &probe.nonce)? {
                    return Ok(());
                }
            }
            Ok(Ok(TelegramWsEvent::Ping(p))) => {
                let rem_pong = deadline.saturating_duration_since(tokio::time::Instant::now());
                if !rem_pong.is_zero() {
                    let _ = tokio::time::timeout(rem_pong, ws.send_pong(&p)).await;
                }
            }
            Ok(Ok(TelegramWsEvent::Close(_))) | Ok(Ok(TelegramWsEvent::Eof)) => {
                return Err(TransportError::Protocol(
                    "Telegram WS closed before MTProto resPQ".to_string(),
                ));
            }
            Ok(Err(e)) => return Err(TransportError::Io(e)),
            Err(_) => {
                return Err(TransportError::Timeout(
                    "Timed out waiting for MTProto resPQ over WebSocket".to_string(),
                ));
            }
        }
    }
}

fn build_ws_frame(opcode: u8, data: &[u8]) -> Vec<u8> {
    let len = data.len();
    let mut frame = Vec::with_capacity(14 + len);
    frame.push(0x80 | (opcode & 0x0f));

    if len < 126 {
        frame.push(0x80 | (len as u8));
    } else if len <= 65_535 {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        frame.push(0x80 | 127);
        frame.extend_from_slice(&(len as u64).to_be_bytes());
    }

    let mut mask = [0u8; 4];
    rand::thread_rng().fill_bytes(&mut mask);
    frame.extend_from_slice(&mask);

    let payload_start = frame.len();
    frame.extend_from_slice(data);
    for (idx, byte) in frame[payload_start..].iter_mut().enumerate() {
        *byte ^= mask[idx & 3];
    }
    frame
}

fn try_pop_ws_event(
    read_buf: &mut Vec<u8>,
    frag_buf: &mut Vec<u8>,
    expecting_cont: &mut bool,
) -> io::Result<Option<TelegramWsEvent>> {
    loop {
        if read_buf.len() < 2 {
            return Ok(None);
        }

        let b0 = read_buf[0];
        let b1 = read_buf[1];
        let fin = (b0 & 0x80) != 0;
        let opcode = b0 & 0x0f;
        let masked = (b1 & 0x80) != 0;
        let len_code = b1 & 0x7f;

        let mut hdr_len = 2usize;
        let payload_len = match len_code {
            0..=125 => len_code as usize,
            126 => {
                if read_buf.len() < 4 {
                    return Ok(None);
                }
                hdr_len = 4;
                u16::from_be_bytes([read_buf[2], read_buf[3]]) as usize
            }
            _ => {
                if read_buf.len() < 10 {
                    return Ok(None);
                }
                hdr_len = 10;
                let payload_len_u64 = u64::from_be_bytes([
                    read_buf[2],
                    read_buf[3],
                    read_buf[4],
                    read_buf[5],
                    read_buf[6],
                    read_buf[7],
                    read_buf[8],
                    read_buf[9],
                ]);
                if payload_len_u64 > 8 * 1024 * 1024 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "WS frame exceeds 8 MiB bound",
                    ));
                }
                payload_len_u64 as usize
            }
        };
        if payload_len > 8 * 1024 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "WS frame exceeds 8 MiB bound",
            ));
        }

        if opcode >= 0x08 && (payload_len > 125 || !fin) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "WS control frame must be unfragmented and <= 125 bytes",
            ));
        }
        let mask_offset = hdr_len;
        if masked {
            hdr_len += 4;
        }
        if read_buf.len() < hdr_len + payload_len {
            return Ok(None);
        }

        let mut payload = read_buf[hdr_len..hdr_len + payload_len].to_vec();
        if masked {
            let mut m = [0u8; 4];
            m.copy_from_slice(&read_buf[mask_offset..mask_offset + 4]);
            for (i, byte) in payload.iter_mut().enumerate() {
                *byte ^= m[i & 3];
            }
        }
        read_buf.drain(..hdr_len + payload_len);

        match opcode {
            0x08 => return Ok(Some(TelegramWsEvent::Close(payload))),
            0x09 => return Ok(Some(TelegramWsEvent::Ping(payload))),
            0x0a => continue,
            0x01 | 0x02 => {
                if *expecting_cont {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unexpected WS data frame while expecting continuation",
                    ));
                }
                if frag_buf.len().saturating_add(payload.len()) > 8 * 1024 * 1024 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "WS fragmented message exceeds 8 MiB bound",
                    ));
                }
                frag_buf.extend_from_slice(&payload);
                if fin {
                    *expecting_cont = false;
                    return Ok(Some(TelegramWsEvent::Binary(std::mem::take(frag_buf))));
                }
                *expecting_cont = true;
            }
            0x00 if *expecting_cont => {
                if frag_buf.len().saturating_add(payload.len()) > 8 * 1024 * 1024 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "WS fragmented message exceeds 8 MiB bound",
                    ));
                }
                frag_buf.extend_from_slice(&payload);
                if fin {
                    *expecting_cont = false;
                    return Ok(Some(TelegramWsEvent::Binary(std::mem::take(frag_buf))));
                }
            }
            0x00 => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unsolicited WS continuation frame",
                ));
            }
            _ => continue,
        }
    }
}

async fn read_ws_event_from<S>(
    stream: &mut S,
    read_buf: &mut Vec<u8>,
    frag_buf: &mut Vec<u8>,
    expecting_cont: &mut bool,
) -> io::Result<TelegramWsEvent>
where
    S: AsyncRead + Unpin,
{
    let mut tmp = [0u8; 4096];
    loop {
        if let Some(ev) = try_pop_ws_event(read_buf, frag_buf, expecting_cont)? {
            return Ok(ev);
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            if *expecting_cont || !frag_buf.is_empty() {
                *expecting_cont = false;
                frag_buf.clear();
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF inside fragmented WS message",
                ));
            }
            return Ok(TelegramWsEvent::Eof);
        }
        read_buf.extend_from_slice(&tmp[..n]);
    }
}

/// Probes a direct Telegram WS gateway or custom WS relay end-to-end: validates HTTP `101 Switching Protocols`
/// AND completes an obfuscated2 MTProto `req_pq_multi -> resPQ` exchange over RFC 6455 binary frames.
pub async fn probe_telegram_ws_e2e_over_stream<S>(
    stream: &mut S,
    host_header: &str,
    request_path: &str,
    target_domain_hdr: Option<&str>,
    dc_id: u8,
    timeout: Duration,
) -> Result<(), TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let deadline = tokio::time::Instant::now() + timeout;
    let mut read_buf = match send_ws_upgrade_handshake_with_path(
        stream,
        host_header,
        request_path,
        target_domain_hdr,
        timeout,
    )
    .await?
    {
        WsUpgradeOutcome::Upgraded(leftover) => leftover,
        WsUpgradeOutcome::RedirectHost(host) => {
            return Err(TransportError::Protocol(format!(
                "Telegram WS redirected to {host}"
            )));
        }
    };

    let mut probe = build_mtproto_req_pq_multi_probe(dc_id);
    let f1 = build_ws_frame(0x02, &probe.init);
    let f2 = build_ws_frame(0x02, &probe.request);
    let rem_write = deadline.saturating_duration_since(tokio::time::Instant::now());
    if rem_write.is_zero() {
        return Err(TransportError::Timeout(
            "Timed out before MTProto WS write".to_string(),
        ));
    }
    tokio::time::timeout(rem_write, stream.write_all(&f1))
        .await
        .map_err(|_| TransportError::Timeout("MTProto WS init write timed out".to_string()))??;
    tokio::time::timeout(rem_write, stream.write_all(&f2))
        .await
        .map_err(|_| TransportError::Timeout("MTProto WS req write timed out".to_string()))??;
    tokio::time::timeout(rem_write, stream.flush())
        .await
        .map_err(|_| TransportError::Timeout("MTProto WS flush timed out".to_string()))??;

    let mut frag_buf = Vec::new();
    let mut expecting_cont = false;
    let mut plain_buf = Vec::with_capacity(256);
    loop {
        let now = tokio::time::Instant::now();
        let rem = deadline.saturating_duration_since(now);
        if rem.is_zero() {
            return Err(TransportError::Timeout(
                "Timed out waiting for MTProto resPQ over WS".to_string(),
            ));
        }
        match tokio::time::timeout(
            rem,
            read_ws_event_from(stream, &mut read_buf, &mut frag_buf, &mut expecting_cont),
        )
        .await
        {
            Ok(Ok(TelegramWsEvent::Binary(mut data))) => {
                probe.decrypt_cipher.apply_keystream(&mut data);
                plain_buf.extend_from_slice(&data);
                if parse_mtproto_abridged_res_pq(&plain_buf, &probe.nonce)? {
                    return Ok(());
                }
            }
            Ok(Ok(TelegramWsEvent::Ping(p))) => {
                let pong = build_ws_frame(0x0a, &p);
                let rem_pong = deadline.saturating_duration_since(tokio::time::Instant::now());
                if !rem_pong.is_zero() {
                    let _ = tokio::time::timeout(rem_pong, async {
                        stream.write_all(&pong).await?;
                        stream.flush().await
                    })
                    .await;
                }
            }
            Ok(Ok(TelegramWsEvent::Close(_))) | Ok(Ok(TelegramWsEvent::Eof)) => {
                return Err(TransportError::Protocol(
                    "Telegram WS closed before MTProto resPQ".to_string(),
                ));
            }
            Ok(Err(e)) => return Err(TransportError::Io(e)),
            Err(_) => {
                return Err(TransportError::Timeout(
                    "Timed out waiting for MTProto resPQ over WS".to_string(),
                ));
            }
        }
    }
}

/// Probes a custom relay/direct WebSocket handshake path (`HTTP/1.1 101 Switching Protocols`).
pub async fn probe_telegram_ws_upgrade_with_path<S>(
    stream: &mut S,
    host_header: &str,
    request_path: &str,
    target_domain_hdr: Option<&str>,
    timeout: Duration,
) -> Result<(), TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    match send_ws_upgrade_handshake_with_path(
        stream,
        host_header,
        request_path,
        target_domain_hdr,
        timeout,
    )
    .await?
    {
        WsUpgradeOutcome::Upgraded(_) => Ok(()),
        WsUpgradeOutcome::RedirectHost(host) => Err(TransportError::Protocol(format!(
            "Telegram WS redirected to {host}"
        ))),
    }
}

/// Probes `GET /apiws` over an established TLS stream and verifies `HTTP/1.1 101 Switching Protocols`.
pub async fn probe_telegram_ws_upgrade<S>(
    tls: &mut crate::TlsStream<S>,
    domain: &str,
    timeout: Duration,
) -> Result<(), TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    probe_telegram_ws_upgrade_with_path(tls, domain, "/apiws", None, timeout).await
}

/// Builds the ordered list of desync strategies for `TelegramWsStream` handshakes,
/// honoring cached winners and per-service `telegram` overrides before plain TLS and fallback DPI chain.
pub fn ws_desync_candidates(
    compat: &LocalCompatProfile,
    cached: Option<Option<DesyncStrategy>>,
    use_desync: bool,
) -> Vec<Option<DesyncStrategy>> {
    if !use_desync {
        return vec![None];
    }
    let mut out: Vec<Option<DesyncStrategy>> = Vec::with_capacity(8);
    let allow_tls_rec = compat.tls_record_split;
    let push_unique = |list: &mut Vec<Option<DesyncStrategy>>, item: Option<DesyncStrategy>| {
        if let Some(s) = item {
            if !allow_tls_rec && crate::local_compat::strategy_uses_tls_record_split(s) {
                return;
            }
        }
        if !list.contains(&item) {
            list.push(item);
        }
    };

    if let Some(c) = cached {
        push_unique(&mut out, c);
    }

    let tg_override =
        resolve_sni_override_mode(Some("kws2.web.telegram.org"), &compat.sni_strategy_map).or_else(
            || {
                compat
                    .sni_strategy_map
                    .iter()
                    .find(|(k, _)| k.trim().eq_ignore_ascii_case("telegram"))
                    .map(|(_, &m)| m)
            },
        );
    if let Some(mode) = tg_override {
        if mode != TcpDesyncMode::Auto {
            push_unique(&mut out, Some(resolve_strategy(mode, None)));
        }
    }

    push_unique(&mut out, None);

    if compat.desync_mode != TcpDesyncMode::Auto {
        push_unique(&mut out, Some(resolve_strategy(compat.desync_mode, None)));
    }

    for strat in [
        DesyncStrategy::RawOobSni,
        DesyncStrategy::Split1OobSni,
        DesyncStrategy::Split1DisorderSni,
        DesyncStrategy::Disorder1TlsRecSni,
        DesyncStrategy::MultiSplitSniTlsRec,
        DesyncStrategy::RawMultiSplitSni,
        DesyncStrategy::MssSplitSni,
        DesyncStrategy::RawSplitSni,
        DesyncStrategy::HostFakeSplit,
        DesyncStrategy::FakeTtl3TlsRecOob,
        DesyncStrategy::MultiDisorderSni,
        DesyncStrategy::WinClampMssDisorder,
        DesyncStrategy::RawDisorderSni,
        DesyncStrategy::FakeTtlTlsRec,
        DesyncStrategy::FakeTtlOob,
        DesyncStrategy::OobPos1,
        DesyncStrategy::HybridMssOob,
        DesyncStrategy::HybridTlsRecOob,
        DesyncStrategy::Ttl2DisorderMss,
        DesyncStrategy::OobMultiSplit,
        DesyncStrategy::SniMicroLadder,
        DesyncStrategy::TlsRecVerFuzzSni,
        DesyncStrategy::HybridWinClampOob,
    ] {
        push_unique(&mut out, Some(strat));
    }

    out
}

fn is_cloudflare_anycast_ip(ip: IpAddr) -> bool {
    let IpAddr::V4(v4) = ip else {
        return false;
    };
    let val = u32::from(v4);
    let in_cidr = |base: [u8; 4], prefix: u32| -> bool {
        let mask = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
        (val & mask) == (u32::from(Ipv4Addr::from(base)) & mask)
    };
    in_cidr([104, 16, 0, 0], 12)
        || in_cidr([172, 64, 0, 0], 13)
        || in_cidr([162, 158, 0, 0], 15)
        || in_cidr([188, 114, 96, 0], 20)
        || in_cidr([198, 41, 128, 0], 17)
        || in_cidr([141, 101, 64, 0], 18)
}

/// Well-known Cloudflare Anycast edge IPv4 endpoints supporting HTTP/80 and TLS/443 fronting.
pub const CLOUDFLARE_ANYCAST_EDGE_IPS: [IpAddr; 5] = [
    IpAddr::V4(Ipv4Addr::new(162, 159, 136, 232)),
    IpAddr::V4(Ipv4Addr::new(162, 159, 135, 42)),
    IpAddr::V4(Ipv4Addr::new(104, 16, 132, 229)),
    IpAddr::V4(Ipv4Addr::new(104, 17, 148, 22)),
    IpAddr::V4(Ipv4Addr::new(172, 64, 155, 209)),
];

const BUILTIN_SHIFTED_CF_DOMAINS: [&str; 20] = [
    "virkgj.com",
    "vmmzovy.com",
    "mkuosckvso.com",
    "zaewayzmplad.com",
    "twdmbzcm.com",
    "awzwsldi.com",
    "clngqrflngqin.com",
    "tjacxbqtj.com",
    "bxaxtxmrw.com",
    "dmohrsgmohcrwb.com",
    "vwbmtmoi.com",
    "khgrre.com",
    "ulihssf.com",
    "tmhqsdqmfpmk.com",
    "xwuwoqbm.com",
    "orgcnunpj.com",
    "zhkuldz.com",
    "zypoljnslxa.com",
    "efabnxaowuzs.com",
    "zaftuzsftqdq.com",
];

/// Decodes a Caesar-shifted `.com` token into its `.co.uk` Cloudflare proxy domain.
pub fn decode_shifted_cf_domain(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() <= 4 || !trimmed.to_ascii_lowercase().ends_with(".com") {
        return trimmed.to_string();
    }
    let prefix = &trimmed[..trimmed.len() - 4];
    let shift = prefix.bytes().filter(|b| b.is_ascii_alphabetic()).count();
    let mut out = String::with_capacity(prefix.len() + 6);
    for b in prefix.bytes() {
        if b.is_ascii_lowercase() {
            let off = ((b - b'a') as usize + 26 - (shift % 26)) % 26;
            out.push((b'a' + off as u8) as char);
        } else if b.is_ascii_uppercase() {
            let off = ((b - b'A') as usize + 26 - (shift % 26)) % 26;
            out.push((b'A' + off as u8) as char);
        } else {
            out.push(b as char);
        }
    }
    out.push_str(".co.uk");
    out
}

/// Normalizes and validates a Cloudflare proxy base domain (rejecting URLs, IP literals, and Telegram hosts).
pub fn normalize_cf_proxy_domain(raw: &str) -> Option<String> {
    let mut s = raw.trim().to_ascii_lowercase();
    if s.is_empty()
        || s.bytes()
            .any(|b| b.is_ascii_whitespace() || !(0x20..=0x7e).contains(&b))
    {
        return None;
    }
    if let Some(rest) = s.strip_prefix("https://") {
        s = rest.to_string();
    } else if let Some(rest) = s.strip_prefix("http://") {
        s = rest.to_string();
    } else if s.contains("://") {
        return None;
    }
    s = s
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .trim_end_matches('.')
        .to_string();
    if s.is_empty()
        || s.len() > 253
        || s.contains(':')
        || s.contains('@')
        || s.parse::<IpAddr>().is_ok()
        || s == "web.telegram.org"
        || s.ends_with(".web.telegram.org")
    {
        return None;
    }
    let labels: Vec<&str> = s.split('.').collect();
    if labels.len() < 2 {
        return None;
    }
    if labels.iter().all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    }) {
        Some(s)
    } else {
        None
    }
}

/// Returns the ordered built-in Cloudflare proxy domains for zero-config mobile fallback.
pub fn builtin_cf_proxy_domains() -> Vec<String> {
    let mut out = Vec::with_capacity(BUILTIN_SHIFTED_CF_DOMAINS.len());
    for token in BUILTIN_SHIFTED_CF_DOMAINS {
        if let Some(norm) = normalize_cf_proxy_domain(&decode_shifted_cf_domain(token)) {
            if !out.contains(&norm) {
                out.push(norm);
            }
        }
    }
    out
}

/// Formats the `Host:` header for a DC-specific Cloudflare proxy WebSocket endpoint (`kws{dc}.{domain}`, never `-1`).
pub fn cf_proxy_host(dc_id: u8, base_domain: &str) -> String {
    let effective_dc = if (1..=5).contains(&dc_id) { dc_id } else { 2 };
    format!("kws{effective_dc}.{base_domain}")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CfFailureKind {
    Dns,
    RateLimit429,
    Forbidden403,
    Server5xx,
    Timeout,
    Tls,
    WebSocket,
}

/// Classifies a transport failure on a Cloudflare proxy domain for cooldown scheduling.
pub fn classify_cf_failure(err: &TransportError) -> CfFailureKind {
    match err {
        TransportError::Timeout(_) => CfFailureKind::Timeout,
        TransportError::TlsCert(_) => CfFailureKind::Tls,
        TransportError::Protocol(msg) => {
            if msg.contains("HTTP 429") {
                CfFailureKind::RateLimit429
            } else if msg.contains("HTTP 403") {
                CfFailureKind::Forbidden403
            } else if msg.contains("HTTP 5") {
                CfFailureKind::Server5xx
            } else if msg.contains("TLS") {
                CfFailureKind::Tls
            } else {
                CfFailureKind::WebSocket
            }
        }
        TransportError::Io(io_err) => {
            if io_err.kind() == io::ErrorKind::TimedOut {
                CfFailureKind::Timeout
            } else {
                let s = io_err.to_string().to_ascii_lowercase();
                if s.contains("dns") || s.contains("resolve") || s.contains("lookup") {
                    CfFailureKind::Dns
                } else {
                    CfFailureKind::WebSocket
                }
            }
        }
        _ => CfFailureKind::WebSocket,
    }
}

#[derive(Debug, Default, Clone)]
struct CfDomainHealth {
    success_count: u32,
    failure_count: u32,
    consecutive_failures: u32,
    last_latency_ms: u32,
    last_success_at: Option<Instant>,
    last_failure_at: Option<Instant>,
    cooldown_until: Option<Instant>,
}

impl CfDomainHealth {
    fn cooldown_secs(kind: CfFailureKind, consecutive: u32) -> u64 {
        let progressive = match consecutive {
            0..=1 => 30,
            2 => 120,
            _ => 300,
        };
        match kind {
            CfFailureKind::Forbidden403 => progressive.max(600),
            CfFailureKind::RateLimit429 => progressive.max(300),
            CfFailureKind::Server5xx | CfFailureKind::Dns => progressive.max(120),
            CfFailureKind::Timeout | CfFailureKind::Tls | CfFailureKind::WebSocket => progressive,
        }
    }

    fn score(&self, now: Instant) -> i32 {
        let mut score: i32 = 100;
        score += (self.success_count.min(3) as i32) * 4;
        if let Some(last_fail) = self.last_failure_at {
            if now >= last_fail {
                let age_secs = now.duration_since(last_fail).as_secs();
                let raw_pen = (self.failure_count.min(5) as i32) * 4
                    + (self.consecutive_failures.min(5) as i32) * 12;
                let decayed = if age_secs <= 10 * 60 {
                    raw_pen
                } else if age_secs <= 60 * 60 {
                    raw_pen / 2
                } else if age_secs <= 6 * 60 * 60 {
                    raw_pen / 4
                } else {
                    0
                };
                score -= decayed;
            }
        }
        if self.last_latency_ms > 0 {
            score -= (self.last_latency_ms / 250).min(12) as i32;
        }
        if let Some(last_ok) = self.last_success_at {
            if self.last_failure_at.is_none_or(|lf| last_ok >= lf) && now >= last_ok {
                let age = now.duration_since(last_ok).as_secs();
                if age <= 5 * 60 {
                    score += 30;
                } else if age <= 30 * 60 {
                    score += 15;
                } else if age <= 2 * 60 * 60 {
                    score += 5;
                }
            }
        }
        score
    }
}

/// Thread-safe health, rotation, and cooldown pool for Cloudflare Proxy WebSocket domains per DC.
pub struct CfProxyPool {
    builtin: Vec<String>,
    state: Mutex<CfProxyPoolInner>,
}

#[derive(Default)]
struct CfProxyPoolInner {
    health: HashMap<(u8, String), CfDomainHealth>,
    cursor: usize,
}

impl Default for CfProxyPool {
    fn default() -> Self {
        Self::new()
    }
}

impl CfProxyPool {
    pub fn new() -> Self {
        Self {
            builtin: builtin_cf_proxy_domains(),
            state: Mutex::new(CfProxyPoolInner::default()),
        }
    }

    pub fn select_candidates(&self, dc_id: u8, manual_domains: &[String]) -> Vec<(String, bool)> {
        let now = Instant::now();
        let mut inner = self.state.lock();
        let mut manual_norm = Vec::new();
        for raw in manual_domains {
            if let Some(norm) = normalize_cf_proxy_domain(raw) {
                if !manual_norm.contains(&norm) {
                    manual_norm.push(norm);
                }
            }
        }

        let start = if self.builtin.is_empty() {
            0
        } else {
            inner.cursor % self.builtin.len()
        };
        if !self.builtin.is_empty() {
            inner.cursor = (inner.cursor + 1) % self.builtin.len();
        }

        let mut ready: Vec<(bool, i32, String)> = Vec::new();
        let mut cooling: Vec<(Instant, bool, String)> = Vec::new();
        let mut seen = HashSet::new();

        for dom in &manual_norm {
            seen.insert(dom.clone());
            let h = inner.health.get(&(dc_id, dom.clone()));
            if let Some(until) = h.and_then(|st| st.cooldown_until).filter(|&u| now < u) {
                cooling.push((until, true, dom.clone()));
            } else {
                let s = h.map(|st| st.score(now)).unwrap_or(100);
                ready.push((true, s, dom.clone()));
            }
        }

        if !self.builtin.is_empty() {
            for offset in 0..self.builtin.len() {
                let dom = &self.builtin[(start + offset) % self.builtin.len()];
                if !seen.insert(dom.clone()) {
                    continue;
                }
                let h = inner.health.get(&(dc_id, dom.clone()));
                if let Some(until) = h.and_then(|st| st.cooldown_until).filter(|&u| now < u) {
                    cooling.push((until, false, dom.clone()));
                } else {
                    let s = h.map(|st| st.score(now)).unwrap_or(100);
                    ready.push((false, s, dom.clone()));
                }
            }
        }

        // Preserve insertion order within equal scores while prioritizing manual, then highest score.
        let mut manual_ready: Vec<String> = Vec::new();
        let mut builtin_ready: Vec<(i32, usize, String)> = Vec::new();
        for (idx, (is_manual, score, dom)) in ready.into_iter().enumerate() {
            if is_manual {
                manual_ready.push(dom);
            } else {
                builtin_ready.push((score, idx, dom));
            }
        }
        builtin_ready.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

        let mut out: Vec<(String, bool)> = manual_ready.into_iter().map(|d| (d, true)).collect();
        out.extend(builtin_ready.into_iter().map(|(_, _, d)| (d, false)));

        if out.is_empty() && !cooling.is_empty() {
            cooling.sort_by_key(|(until, is_manual, _)| (!*is_manual, *until));
            for (_, is_manual, dom) in cooling.into_iter().take(2) {
                out.push((dom, is_manual));
            }
        }
        out
    }

    pub fn record_success(&self, dc_id: u8, domain: &str, latency_ms: u32) {
        let Some(norm) = normalize_cf_proxy_domain(domain) else {
            return;
        };
        let mut inner = self.state.lock();
        if inner.health.len() > 256 {
            let now = Instant::now();
            inner
                .health
                .retain(|_, st| st.cooldown_until.is_some_and(|u| now < u) || st.success_count > 0);
        }
        let entry = inner.health.entry((dc_id, norm)).or_default();
        entry.success_count = entry.success_count.saturating_add(1);
        entry.consecutive_failures = 0;
        entry.cooldown_until = None;
        entry.last_success_at = Some(Instant::now());
        if latency_ms > 0 {
            entry.last_latency_ms = latency_ms;
        }
    }

    pub fn record_failure(&self, dc_id: u8, domain: &str, kind: CfFailureKind) {
        let Some(norm) = normalize_cf_proxy_domain(domain) else {
            return;
        };
        let now = Instant::now();
        let mut inner = self.state.lock();
        let entry = inner.health.entry((dc_id, norm)).or_default();
        if entry.cooldown_until.is_some_and(|u| now < u) {
            return;
        }
        entry.failure_count = entry.failure_count.saturating_add(1);
        entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
        entry.last_failure_at = Some(now);
        let secs = CfDomainHealth::cooldown_secs(kind, entry.consecutive_failures);
        entry.cooldown_until = Some(now + Duration::from_secs(secs));
    }

    pub fn clear(&self) {
        let mut inner = self.state.lock();
        inner.health.clear();
        inner.cursor = 0;
    }

    #[cfg(test)]
    pub(crate) fn is_cooling_down(&self, dc_id: u8, domain: &str) -> bool {
        let Some(norm) = normalize_cf_proxy_domain(domain) else {
            return false;
        };
        let now = Instant::now();
        self.state
            .lock()
            .health
            .get(&(dc_id, norm))
            .and_then(|st| st.cooldown_until)
            .is_some_and(|u| now < u)
    }
}

static GLOBAL_CF_PROXY_POOL: OnceLock<CfProxyPool> = OnceLock::new();

pub fn global_cf_proxy_pool() -> &'static CfProxyPool {
    GLOBAL_CF_PROXY_POOL.get_or_init(CfProxyPool::new)
}

/// Result of a live Cloudflare Proxy reachability probe (`WS/80` alt ports or split-SNI `WSS/443`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CfProxyProbeHit {
    pub domain: String,
    pub host: String,
    pub edge_ip: IpAddr,
    pub port: u16,
    pub use_tls: bool,
    pub strategy: Option<DesyncStrategy>,
    pub rtt_ms: u32,
}

async fn resolve_cf_proxy_edges(
    base_domain: &str,
    host_header: &str,
    is_manual: bool,
    edge_offset: usize,
    tls_profile: &TlsClientProfile,
    protector: &dyn SocketProtector,
) -> Vec<IpAddr> {
    let mut ips = Vec::with_capacity(8);
    if is_manual {
        let doh = resolve_ws_fallback_doh_ips(
            &[host_header.to_string(), base_domain.to_string()],
            tls_profile,
            protector,
        )
        .await;
        for ip in doh {
            if !ips.contains(&ip) {
                ips.push(ip);
            }
        }
    }
    let total = CLOUDFLARE_EDGE_POOL.len();
    for step in 0..4 {
        let edge = CLOUDFLARE_EDGE_POOL[(edge_offset * 3 + step) % total];
        if !ips.contains(&edge) {
            ips.push(edge);
        }
    }
    for &edge in &CLOUDFLARE_ANYCAST_EDGE_IPS {
        if !ips.contains(&edge) {
            ips.push(edge);
        }
    }
    ips
}

async fn map_cf_edge_targets(
    targets: &[(String, String, IpAddr)],
    ports: &[u16],
    default_port: u16,
    protector: &dyn SocketProtector,
) -> Vec<(String, String, IpAddr, u16)> {
    let clean = discover_reachable_cloudflare_edge_with_ref(
        None,
        ports,
        Duration::from_millis(850),
        protector,
    )
    .await;
    if clean.is_empty() {
        targets
            .iter()
            .map(|(d, h, ip)| (d.clone(), h.clone(), *ip, default_port))
            .collect()
    } else {
        targets
            .iter()
            .enumerate()
            .map(|(i, (d, h, ip))| {
                // Preserve non-Cloudflare (e.g., manual dedicated) resolved IPs instead of replacing with CF edge pool.
                if !crate::cloudflare_edge::is_cloudflare_ip(*ip) {
                    (d.clone(), h.clone(), *ip, default_port)
                } else {
                    let edge = clean[i % clean.len()];
                    (d.clone(), h.clone(), edge.ip(), edge.port())
                }
            })
            .collect()
    }
}

/// Probes available Cloudflare Proxy domains (`WS/80` alt ports first when enabled, followed by
/// HTTP-split `WS/80` and split-SNI `WSS/443`), verifying BOTH WebSocket 101 AND MTProto `resPQ`
/// round-trip before declaring success.
pub async fn probe_cf_proxy_for_dc(
    dc_id: u8,
    compat: &LocalCompatProfile,
    tls_profile: &TlsClientProfile,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Option<CfProxyProbeHit> {
    probe_cf_proxy_for_dc_filtered(dc_id, compat, tls_profile, timeout, protector, false).await
}

/// Filtered variant of `probe_cf_proxy_for_dc` allowing callers (e.g. negative-feedback AutoTune)
/// to skip `WS/80` when `cf_ws80` failed at runtime and force verified `WSS/443`.
pub async fn probe_cf_proxy_for_dc_filtered(
    dc_id: u8,
    compat: &LocalCompatProfile,
    tls_profile: &TlsClientProfile,
    timeout: Duration,
    protector: &dyn SocketProtector,
    skip_ws80: bool,
) -> Option<CfProxyProbeHit> {
    if !compat.telegram_cf_proxy_enabled {
        return None;
    }
    let pool = global_cf_proxy_pool();
    let candidates = pool.select_candidates(dc_id, &compat.telegram_cf_proxy_domains);
    if candidates.is_empty() {
        return None;
    }

    let per_try = timeout
        .max(Duration::from_millis(1600))
        .min(Duration::from_millis(2400));

    let mut targets: Vec<(String, String, IpAddr)> = Vec::with_capacity(3);
    for (idx, (domain, is_manual)) in candidates.into_iter().take(3).enumerate() {
        let host = cf_proxy_host(dc_id, &domain);
        let edges =
            resolve_cf_proxy_edges(&domain, &host, is_manual, idx, tls_profile, protector).await;
        if let Some(&edge_ip) = edges.first() {
            targets.push((domain, host, edge_ip));
        }
    }
    if targets.is_empty() {
        return None;
    }

    // Phase 1: Clean-edge discovery across official HTTP proxy ports (80, 8080, 8880, 2052, 2082, 2086, 2095),
    // verifying both WebSocket 101 Upgrade AND MTProto resPQ round-trip.
    if compat.telegram_cf_proxy_ws80 && !skip_ws80 {
        let http_targets =
            map_cf_edge_targets(&targets, &CLOUDFLARE_ALT_HTTP_PORTS, 80, protector).await;

        for strat in [None, Some(DesyncStrategy::RawSplitSni)] {
            let probe_one = |target: Option<(String, String, IpAddr, u16)>| async move {
                let (domain, host, edge_ip, port) = target?;
                let started = Instant::now();
                let res = match TelegramWsStream::connect_cf_proxy_single(
                    edge_ip,
                    port,
                    &domain,
                    &host,
                    false,
                    strat,
                    compat,
                    tls_profile,
                    per_try,
                    protector,
                )
                .await
                {
                    Ok(mut ws) => verify_mtproto_over_ws(&mut ws, dc_id, per_try).await,
                    Err(e) => Err(e),
                };
                Some((
                    domain,
                    host,
                    edge_ip,
                    port,
                    res,
                    started.elapsed().as_millis() as u32,
                ))
            };

            let (r0, r1, r2) = tokio::join!(
                probe_one(http_targets.first().cloned()),
                probe_one(http_targets.get(1).cloned()),
                probe_one(http_targets.get(2).cloned()),
            );
            if let Some(hit) = [r0, r1, r2].into_iter().flatten().find_map(
                |(domain, host, edge_ip, port, res, rtt_ms)| {
                    res.ok().map(|_| CfProxyProbeHit {
                        domain,
                        host,
                        edge_ip,
                        port,
                        use_tls: false,
                        strategy: strat,
                        rtt_ms,
                    })
                },
            ) {
                pool.record_success(dc_id, &hit.domain, hit.rtt_ms);
                return Some(hit);
            }
        }
    }

    // Phase 2: Split-SNI WSS across clean edges and official HTTPS proxy ports (443, 8443, 2053, 2083, 2087, 2096).
    let https_slice = &targets[..targets.len().min(2)];
    let https_targets =
        map_cf_edge_targets(https_slice, &CLOUDFLARE_ALT_HTTPS_PORTS, 443, protector).await;

    for (domain, host, edge_ip, port) in &https_targets {
        for strat_opt in [
            None,
            Some(DesyncStrategy::Split1OobSni),
            Some(DesyncStrategy::RawOobSni),
            Some(DesyncStrategy::RawSplitSni),
        ] {
            let started = Instant::now();
            match TelegramWsStream::connect_cf_proxy_single(
                *edge_ip,
                *port,
                domain,
                host,
                true,
                strat_opt,
                compat,
                tls_profile,
                per_try,
                protector,
            )
            .await
            {
                Ok(mut ws) => {
                    if verify_mtproto_over_ws(&mut ws, dc_id, per_try)
                        .await
                        .is_ok()
                    {
                        let rtt_ms = started.elapsed().as_millis() as u32;
                        pool.record_success(dc_id, domain, rtt_ms);
                        return Some(CfProxyProbeHit {
                            domain: domain.clone(),
                            host: host.clone(),
                            edge_ip: *edge_ip,
                            port: *port,
                            use_tls: true,
                            strategy: strat_opt,
                            rtt_ms,
                        });
                    }
                    pool.record_failure(dc_id, domain, CfFailureKind::WebSocket);
                }
                Err(err) => {
                    if matches!(err, TransportError::TlsCert(_)) {
                        pool.record_failure(dc_id, domain, CfFailureKind::Tls);
                        break;
                    }
                }
            }
        }
    }

    for (domain, _, _) in targets {
        pool.record_failure(dc_id, &domain, CfFailureKind::Timeout);
    }
    None
}

/// Returns alternate Cloudflare Anycast edge IPs when a relay host runs behind Cloudflare Workers/Pages/CDN,
/// letting the relay leverage working Cloudflare paths (e.g., `162.159.x.x` via BootFI desync) even if
/// the default DNS-returned Cloudflare edge IP is throttled or filtered by the mobile operator.
pub fn cloudflare_relay_edge_fallbacks(host: &str, resolved_ips: &[IpAddr]) -> Vec<IpAddr> {
    let lower = host.trim().to_ascii_lowercase();
    let is_cf_host = lower.ends_with(".workers.dev")
        || lower.ends_with(".pages.dev")
        || resolved_ips.iter().copied().any(is_cloudflare_anycast_ip);
    if !is_cf_host {
        return Vec::new();
    }
    let mut out =
        Vec::with_capacity(CLOUDFLARE_ANYCAST_EDGE_IPS.len() + CLOUDFLARE_EDGE_POOL.len());
    for &ip in CLOUDFLARE_ANYCAST_EDGE_IPS
        .iter()
        .chain(CLOUDFLARE_EDGE_POOL.iter())
    {
        if !resolved_ips.contains(&ip) && !out.contains(&ip) {
            out.push(ip);
        }
    }
    out
}

/// Builds ordered same-DC MTProto fallback endpoints `(ip, port)` when direct IPv4/443 SYNs drop:
/// 1) same IP on alt ports `5222`, `80`;
/// 2) official DC IPv6 relay (`443`, `5222`, `80`) for IPv6-capable mobile carriers;
/// 3) up to 2 alternate official IPv4 endpoints in the same DC (`443`, `5222`, `80`).
pub fn telegram_dc_mtproto_fallback_addrs(dc_id: u8, primary_dst: SocketAddr) -> Vec<SocketAddr> {
    let mut out = Vec::with_capacity(12);
    if primary_dst.port() == 443 {
        for alt_port in [5222u16, 80u16] {
            let sa = SocketAddr::new(primary_dst.ip(), alt_port);
            if sa != primary_dst && !out.contains(&sa) {
                out.push(sa);
            }
        }
    }
    if primary_dst.is_ipv4() {
        if let Some(v6_gw) = builtin_ipv6_gateway(dc_id) {
            for p in [443u16, 5222u16, 80u16] {
                let sa = SocketAddr::new(v6_gw, p);
                if !out.contains(&sa) {
                    out.push(sa);
                }
            }
        }
    }
    let alt_v4s: &[[u8; 4]] = match dc_id {
        1 => &[[149, 154, 175, 50], [149, 154, 175, 53]],
        2 => &[
            [149, 154, 167, 50],
            [149, 154, 167, 51],
            [149, 154, 167, 41],
        ],
        3 => &[[149, 154, 175, 100], [149, 154, 175, 101]],
        4 => &[[149, 154, 167, 91], [149, 154, 167, 92]],
        5 => &[[91, 108, 56, 100], [91, 108, 56, 101]],
        _ => &[],
    };
    let mut added_v4 = 0usize;
    for oct in alt_v4s {
        let ip = IpAddr::V4(Ipv4Addr::from(*oct));
        if ip == primary_dst.ip() {
            continue;
        }
        added_v4 += 1;
        for p in [443u16, 5222u16, 80u16] {
            let sa = SocketAddr::new(ip, p);
            if !out.contains(&sa) {
                out.push(sa);
            }
        }
        if added_v4 >= 2 {
            break;
        }
    }
    out
}

async fn resolve_ws_fallback_doh_ips(
    domains: &[String],
    tls_profile: &TlsClientProfile,
    protector: &dyn SocketProtector,
) -> Vec<IpAddr> {
    const DOH_RESOLVERS: [([u8; 4], &str); 3] = [
        ([9, 9, 9, 9], "dns.quad9.net"),
        ([1, 1, 1, 1], "one.one.one.one"),
        ([8, 8, 8, 8], "dns.google"),
    ];
    let timeout = Duration::from_millis(1200);
    let mut out = Vec::with_capacity(8);
    for domain in domains.iter().take(2) {
        for qtype in [1u16, 28u16] {
            let Ok(query) = build_dns_query(0x7a31, domain, qtype) else {
                continue;
            };
            for (octets, host) in DOH_RESOLVERS {
                let doh_sa = SocketAddr::new(IpAddr::V4(Ipv4Addr::from(octets)), 443);
                if let Ok(resp) = resolve_dns_doh(
                    doh_sa,
                    host,
                    "/dns-query",
                    &query,
                    tls_profile,
                    timeout,
                    protector,
                )
                .await
                {
                    if let Some((ips, _)) = extract_dns_answers(&resp) {
                        for ip in ips {
                            if !is_private_or_lan_ip(ip) && !out.contains(&ip) {
                                out.push(ip);
                            }
                        }
                    }
                    if !out.is_empty() {
                        break;
                    }
                }
            }
        }
    }
    out
}

/// Verified RFC 6455 WebSocket binary tunnel over TLS or relay to `kws{dc}/zws{dc}.web.telegram.org/apiws`.
pub struct TelegramWsStream {
    transport: WsTransportStream,
    read_buf: Vec<u8>,
    frag_buf: Vec<u8>,
    expecting_cont: bool,
}

impl TelegramWsStream {
    pub fn candidate_domains(dc_id: u8, is_media: bool) -> Vec<String> {
        let planet = match dc_id {
            1 => "pluto.web.telegram.org",
            2 => "venus.web.telegram.org",
            3 => "aurora.web.telegram.org",
            4 => "vesta.web.telegram.org",
            _ => "flora.web.telegram.org",
        };
        if is_media {
            vec![
                format!("kws{dc_id}-1.web.telegram.org"),
                format!("zws{dc_id}-1.web.telegram.org"),
                format!("kws{dc_id}.web.telegram.org"),
                format!("zws{dc_id}.web.telegram.org"),
                planet.to_string(),
                "web.telegram.org".to_string(),
            ]
        } else {
            vec![
                format!("kws{dc_id}.web.telegram.org"),
                format!("zws{dc_id}.web.telegram.org"),
                format!("kws{dc_id}-1.web.telegram.org"),
                format!("zws{dc_id}-1.web.telegram.org"),
                planet.to_string(),
                "web.telegram.org".to_string(),
            ]
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn connect_cf_proxy_single(
        edge_ip: IpAddr,
        port: u16,
        base_domain: &str,
        host_header: &str,
        use_tls: bool,
        strat_opt: Option<DesyncStrategy>,
        compat: &LocalCompatProfile,
        tls_profile: &TlsClientProfile,
        timeout: Duration,
        protector: &dyn SocketProtector,
    ) -> Result<Self, TransportError> {
        let target = SocketAddr::new(edge_ip, port);
        let mss = strat_opt.and_then(|s| strategy_tcp_mss(s, compat));
        let win_clamp = strat_opt.and_then(strategy_tcp_window_clamp);

        if !use_tls {
            let tcp =
                connect_tcp_protected_with_opts(target, timeout, protector, true, mss, win_clamp)
                    .await?;
            let mut cf_compat = compat.clone();
            if strat_opt.is_some() {
                cf_compat.http_host_mix = true;
            }
            let stream = match strat_opt {
                Some(strat) => MaybeDesyncStream::Desync(Box::new(
                    DesyncFirstWriteStream::with_strategy(tcp, cf_compat, strat),
                )),
                None => MaybeDesyncStream::Plain(tcp),
            };
            let mut transport = WsTransportStream::Plain(stream);
            match send_ws_upgrade_handshake_with_opts(
                &mut transport,
                host_header,
                "/apiws",
                None,
                false,
                timeout,
            )
            .await?
            {
                WsUpgradeOutcome::Upgraded(leftover) => {
                    return Ok(Self {
                        transport,
                        read_buf: leftover,
                        frag_buf: Vec::new(),
                        expecting_cont: false,
                    });
                }
                WsUpgradeOutcome::RedirectHost(h) => {
                    return Err(TransportError::Protocol(format!(
                        "CF proxy WS redirected to {h}"
                    )));
                }
            }
        }

        // Split-SNI WSS/443: verified TLS SNI = base_domain (classical curves first), HTTP Host = kws{dc}.{base_domain}
        let mut last_tls_err = None;
        for classical in [true, false] {
            let tcp =
                connect_tcp_protected_with_opts(target, timeout, protector, true, mss, win_clamp)
                    .await?;
            let stream = match strat_opt {
                Some(strat) => MaybeDesyncStream::Desync(Box::new(
                    DesyncFirstWriteStream::with_strategy(tcp, compat.clone(), strat),
                )),
                None => MaybeDesyncStream::Plain(tcp),
            };
            let mut cf_tls = tls_profile.clone();
            cf_tls.classical_curves_only = classical;
            cf_tls.alpn_http11 = true;

            match connect_tls_stream(stream, base_domain, &cf_tls, timeout).await {
                Ok(tls) => {
                    let mut transport = WsTransportStream::Tls(Box::new(tls));
                    match send_ws_upgrade_handshake_with_opts(
                        &mut transport,
                        host_header,
                        "/apiws",
                        None,
                        false,
                        timeout,
                    )
                    .await?
                    {
                        WsUpgradeOutcome::Upgraded(leftover) => {
                            return Ok(Self {
                                transport,
                                read_buf: leftover,
                                frag_buf: Vec::new(),
                                expecting_cont: false,
                            });
                        }
                        WsUpgradeOutcome::RedirectHost(h) => {
                            return Err(TransportError::Protocol(format!(
                                "CF proxy WSS redirected to {h}"
                            )));
                        }
                    }
                }
                Err(err @ TransportError::TlsCert(_)) => return Err(err),
                Err(e) => {
                    last_tls_err = Some(e);
                }
            }
        }

        Err(last_tls_err
            .unwrap_or_else(|| TransportError::Protocol("CF proxy TLS failed".to_string())))
    }

    #[allow(clippy::too_many_arguments)]
    async fn connect_cf_proxy_pool(
        dc_id: u8,
        compat: &LocalCompatProfile,
        tls_profile: &TlsClientProfile,
        timeout: Duration,
        protector: &dyn SocketProtector,
        use_desync: bool,
    ) -> Result<(Self, WsRouteWinner), TransportError> {
        let pool = global_cf_proxy_pool();
        let candidates = pool.select_candidates(dc_id, &compat.telegram_cf_proxy_domains);
        if candidates.is_empty() {
            return Err(TransportError::Protocol(
                "No Cloudflare proxy domains configured".to_string(),
            ));
        }

        let per_try = timeout
            .max(Duration::from_millis(1800))
            .min(Duration::from_millis(2600));
        let mut last_err = TransportError::Protocol("CF proxy dial failed".to_string());

        let mut resolved_candidates: Vec<(String, String, IpAddr)> = Vec::with_capacity(4);
        for (idx, (domain, is_manual)) in candidates.into_iter().take(4).enumerate() {
            let host = cf_proxy_host(dc_id, &domain);
            let edges =
                resolve_cf_proxy_edges(&domain, &host, is_manual, idx, tls_profile, protector)
                    .await;
            if let Some(&edge_ip) = edges.first() {
                resolved_candidates.push((domain, host, edge_ip));
            } else {
                pool.record_failure(dc_id, &domain, CfFailureKind::Dns);
            }
        }

        // Phase 1: Try plain WS/80 (and official CF HTTP alt ports via clean-edge discovery)
        // across all candidates first, then HTTP Host split/OOB, so one rate-limited domain
        // never stalls on TLS/443 before trying WS on the next clean edge.
        let mut hard_failed: Vec<(String, CfFailureKind)> = Vec::new();
        if compat.telegram_cf_proxy_ws80 {
            let http_candidates = map_cf_edge_targets(
                &resolved_candidates,
                &CLOUDFLARE_ALT_HTTP_PORTS,
                80,
                protector,
            )
            .await;

            for (domain, host, edge_ip, port) in &http_candidates {
                let started = Instant::now();
                match Self::connect_cf_proxy_single(
                    *edge_ip,
                    *port,
                    domain,
                    host,
                    false,
                    None,
                    compat,
                    tls_profile,
                    per_try,
                    protector,
                )
                .await
                {
                    Ok(ws) => {
                        pool.record_success(dc_id, domain, started.elapsed().as_millis() as u32);
                        return Ok((
                            ws,
                            WsRouteWinner::CfProxy {
                                domain: domain.clone(),
                                edge_ip: *edge_ip,
                                port: *port,
                                use_tls: false,
                                strategy: None,
                            },
                        ));
                    }
                    Err(e) => {
                        let kind = classify_cf_failure(&e);
                        if matches!(
                            kind,
                            CfFailureKind::RateLimit429
                                | CfFailureKind::Forbidden403
                                | CfFailureKind::Server5xx
                        ) {
                            pool.record_failure(dc_id, domain, kind);
                            hard_failed.push((domain.clone(), kind));
                        }
                        last_err = e;
                    }
                }
            }

            if use_desync {
                for strat in [DesyncStrategy::RawSplitSni, DesyncStrategy::RawOobSni] {
                    for (domain, host, edge_ip, port) in http_candidates.iter().take(2) {
                        if hard_failed.iter().any(|(d, _)| d == domain) {
                            continue;
                        }
                        let started = Instant::now();
                        if let Ok(ws) = Self::connect_cf_proxy_single(
                            *edge_ip,
                            *port,
                            domain,
                            host,
                            false,
                            Some(strat),
                            compat,
                            tls_profile,
                            per_try,
                            protector,
                        )
                        .await
                        {
                            pool.record_success(
                                dc_id,
                                domain,
                                started.elapsed().as_millis() as u32,
                            );
                            return Ok((
                                ws,
                                WsRouteWinner::CfProxy {
                                    domain: domain.clone(),
                                    edge_ip: *edge_ip,
                                    port: *port,
                                    use_tls: false,
                                    strategy: Some(strat),
                                },
                            ));
                        }
                    }
                }
            }
        }

        // Phase 2: Split-SNI WSS across clean edges and official HTTPS proxy ports (verified cert against base_domain)
        let https_slice = &resolved_candidates[..resolved_candidates.len().min(2)];
        let https_candidates =
            map_cf_edge_targets(https_slice, &CLOUDFLARE_ALT_HTTPS_PORTS, 443, protector).await;

        let tls_strats: Vec<Option<DesyncStrategy>> = if use_desync {
            vec![
                None,
                Some(DesyncStrategy::Split1OobSni),
                Some(DesyncStrategy::RawOobSni),
                Some(DesyncStrategy::RawSplitSni),
            ]
        } else {
            vec![None]
        };
        for (domain, host, edge_ip, port) in https_candidates {
            if hard_failed.iter().any(|(d, _)| d == &domain) {
                continue;
            }
            for &strat_opt in &tls_strats {
                let started = Instant::now();
                match Self::connect_cf_proxy_single(
                    edge_ip,
                    port,
                    &domain,
                    &host,
                    true,
                    strat_opt,
                    compat,
                    tls_profile,
                    per_try,
                    protector,
                )
                .await
                {
                    Ok(ws) => {
                        pool.record_success(dc_id, &domain, started.elapsed().as_millis() as u32);
                        return Ok((
                            ws,
                            WsRouteWinner::CfProxy {
                                domain,
                                edge_ip,
                                port,
                                use_tls: true,
                                strategy: strat_opt,
                            },
                        ));
                    }
                    Err(e) => {
                        let stop_domain = matches!(e, TransportError::TlsCert(_));
                        last_err = e;
                        if stop_domain {
                            break;
                        }
                    }
                }
            }
            pool.record_failure(dc_id, &domain, classify_cf_failure(&last_err));
        }

        Err(last_err)
    }

    #[allow(clippy::too_many_arguments)]
    async fn connect_single_host(
        target: SocketAddr,
        domain: &str,
        compat: &LocalCompatProfile,
        tls_profile: &TlsClientProfile,
        timeout: Duration,
        protector: &dyn SocketProtector,
        use_desync: bool,
        preferred_strategy: Option<Option<DesyncStrategy>>,
    ) -> Result<
        (
            crate::TlsStream<MaybeDesyncStream>,
            WsUpgradeOutcome,
            Option<DesyncStrategy>,
        ),
        TransportError,
    > {
        let mut last_err = TransportError::Protocol("Telegram WS connection failed".to_string());
        let candidates = ws_desync_candidates(compat, preferred_strategy, use_desync);
        let per_try = timeout
            .max(Duration::from_millis(2000))
            .min(Duration::from_millis(2600));
        let host_deadline = tokio::time::Instant::now()
            + timeout.clamp(Duration::from_secs(6), Duration::from_secs(14));

        for strat_opt in candidates.into_iter().take(10) {
            let rem = host_deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                break;
            }
            let try_timeout = per_try.min(rem);
            let mss = strat_opt.and_then(|s| strategy_tcp_mss(s, compat));
            let win_clamp = strat_opt.and_then(strategy_tcp_window_clamp);
            let tcp = match connect_tcp_protected_with_opts(
                target,
                try_timeout,
                protector,
                true,
                mss,
                win_clamp,
            )
            .await
            {
                Ok(s) => s,
                Err(e) => {
                    last_err = e;
                    break;
                }
            };
            let stream = match strat_opt {
                Some(strat) => MaybeDesyncStream::Desync(Box::new(
                    DesyncFirstWriteStream::with_strategy(tcp, compat.clone(), strat),
                )),
                None => MaybeDesyncStream::Plain(tcp),
            };
            let mut tls = match connect_tls_stream(stream, domain, tls_profile, try_timeout).await {
                Ok(t) => t,
                Err(err @ TransportError::TlsCert(_)) => return Err(err),
                Err(e) => {
                    last_err = e;
                    continue;
                }
            };
            match send_ws_upgrade_handshake(&mut tls, domain, try_timeout).await {
                Ok(outcome) => return Ok((tls, outcome, strat_opt)),
                Err(e) => last_err = e,
            }
        }
        Err(last_err)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn connect_with_winner(
        dst_ip: IpAddr,
        dc_id: u8,
        is_media: bool,
        compat: &LocalCompatProfile,
        tls_profile: &TlsClientProfile,
        timeout: Duration,
        protector: &dyn SocketProtector,
        use_desync: bool,
        skip_direct: bool,
        preferred: Option<WsRouteWinner>,
    ) -> Result<(Self, WsRouteWinner, bool), TransportError> {
        let mut ws_tls = tls_profile.clone();
        ws_tls.alpn_http11 = true;
        let mut last_err = TransportError::Protocol("Telegram WS connection failed".to_string());
        let mut direct_tcp_blocked = skip_direct;

        // 0. Fast-path cached winner from previous flow in this network generation.
        let mut tried_custom_relay = false;
        match &preferred {
            Some(WsRouteWinner::CfProxy {
                domain,
                edge_ip,
                port,
                use_tls,
                strategy,
            }) if compat.telegram_cf_proxy_enabled => {
                if *use_tls || compat.telegram_cf_proxy_ws80 {
                    let host = cf_proxy_host(dc_id, domain);
                    let started = Instant::now();
                    match Self::connect_cf_proxy_single(
                        *edge_ip,
                        *port,
                        domain,
                        &host,
                        *use_tls,
                        *strategy,
                        compat,
                        &ws_tls,
                        timeout.min(Duration::from_millis(2400)),
                        protector,
                    )
                    .await
                    {
                        Ok(ws) => {
                            global_cf_proxy_pool().record_success(
                                dc_id,
                                domain,
                                started.elapsed().as_millis() as u32,
                            );
                            return Ok((
                                ws,
                                WsRouteWinner::CfProxy {
                                    domain: domain.clone(),
                                    edge_ip: *edge_ip,
                                    port: *port,
                                    use_tls: *use_tls,
                                    strategy: *strategy,
                                },
                                direct_tcp_blocked,
                            ));
                        }
                        Err(e) => {
                            global_cf_proxy_pool().record_failure(
                                dc_id,
                                domain,
                                classify_cf_failure(&e),
                            );
                            last_err = e;
                        }
                    }
                }
            }
            Some(WsRouteWinner::CustomRelay { relay_ip, strategy }) => {
                if let Some(relay) = compat
                    .telegram_ws_relay_url
                    .as_deref()
                    .and_then(parse_telegram_ws_relay_url)
                {
                    tried_custom_relay = true;
                    let domains = Self::candidate_domains(dc_id, is_media);
                    if let Ok((ws, ip, used_strat)) = Self::connect_relay_endpoint(
                        &relay,
                        &domains[0],
                        compat,
                        &ws_tls,
                        timeout,
                        protector,
                        use_desync,
                        Some((*relay_ip, *strategy)),
                    )
                    .await
                    {
                        return Ok((
                            ws,
                            WsRouteWinner::CustomRelay {
                                relay_ip: ip,
                                strategy: used_strat,
                            },
                            direct_tcp_blocked,
                        ));
                    }
                }
            }
            _ => {}
        }

        let domains = Self::candidate_domains(dc_id, is_media);

        // 1. Direct Telegram WS gateways with bounded concurrent TCP-443 reachability check (eliminates dead-IP hangs).
        if !skip_direct {
            let mut gateway_ips =
                candidate_gateway_ips_with_overrides(dc_id, dst_ip, &compat.telegram_dc_ips);
            let direct_pref = match &preferred {
                Some(WsRouteWinner::Direct { gw_ip, strategy }) => Some((*gw_ip, *strategy)),
                _ => None,
            };
            if let Some((pref_ip, _)) = direct_pref {
                if let Some(pos) = gateway_ips.iter().position(|&ip| ip == pref_ip) {
                    gateway_ips.remove(pos);
                }
                gateway_ips.insert(0, pref_ip);
            }

            let tcp_probe_timeout = Duration::from_millis(1300);
            let check_ip = |ip: Option<IpAddr>| async move {
                let ip = ip?;
                connect_tcp_protected_with_opts(
                    SocketAddr::new(ip, 443),
                    tcp_probe_timeout,
                    protector,
                    true,
                    None,
                    None,
                )
                .await
                .ok()
                .map(|_| ip)
            };
            let (p0, p1, p2, p3) = tokio::join!(
                check_ip(gateway_ips.first().copied()),
                check_ip(gateway_ips.get(1).copied()),
                check_ip(gateway_ips.get(2).copied()),
                check_ip(gateway_ips.get(3).copied()),
            );
            let mut reachable_gws: Vec<IpAddr> = [p0, p1, p2, p3].into_iter().flatten().collect();

            // Second wave: remaining static direct gateway subnets + carrier-independent IPv6 gateway.
            if reachable_gws.is_empty() {
                let mut wave2: Vec<IpAddr> = gateway_ips.iter().skip(4).copied().take(3).collect();
                if dst_ip.is_ipv4() {
                    if let Some(v6_gw) = builtin_ipv6_gateway(dc_id) {
                        if !wave2.contains(&v6_gw) {
                            wave2.push(v6_gw);
                        }
                    }
                }
                if !wave2.is_empty() {
                    let (w0, w1, w2, w3) = tokio::join!(
                        check_ip(wave2.first().copied()),
                        check_ip(wave2.get(1).copied()),
                        check_ip(wave2.get(2).copied()),
                        check_ip(wave2.get(3).copied()),
                    );
                    reachable_gws.extend([w0, w1, w2, w3].into_iter().flatten());
                }
            }

            // Protected DoH edge-IP fallback ONLY if all static direct gateway IPs were unreachable.
            if reachable_gws.is_empty() {
                let doh_ips = resolve_ws_fallback_doh_ips(&domains, &ws_tls, protector).await;
                let extra: Vec<IpAddr> = doh_ips
                    .into_iter()
                    .filter(|ip| !gateway_ips.contains(ip))
                    .take(2)
                    .collect();
                if !extra.is_empty() {
                    let (d0, d1) = tokio::join!(
                        check_ip(extra.first().copied()),
                        check_ip(extra.get(1).copied()),
                    );
                    reachable_gws.extend([d0, d1].into_iter().flatten());
                }
            }

            if reachable_gws.is_empty() {
                direct_tcp_blocked = true;
            } else {
                for gw_ip in reachable_gws {
                    let pref_strat = direct_pref.and_then(|(pip, ps)| (pip == gw_ip).then_some(ps));
                    let target = SocketAddr::new(gw_ip, 443);
                    for domain in &domains {
                        match Self::connect_single_host(
                            target, domain, compat, &ws_tls, timeout, protector, use_desync,
                            pref_strat,
                        )
                        .await
                        {
                            Ok((tls, WsUpgradeOutcome::Upgraded(leftover), used_strat)) => {
                                return Ok((
                                    Self {
                                        transport: WsTransportStream::Tls(Box::new(tls)),
                                        read_buf: leftover,
                                        frag_buf: Vec::new(),
                                        expecting_cont: false,
                                    },
                                    WsRouteWinner::Direct {
                                        gw_ip,
                                        strategy: used_strat,
                                    },
                                    false,
                                ));
                            }
                            Ok((_, WsUpgradeOutcome::RedirectHost(redir_host), used_strat)) => {
                                match Self::connect_single_host(
                                    target,
                                    &redir_host,
                                    compat,
                                    &ws_tls,
                                    timeout,
                                    protector,
                                    use_desync,
                                    Some(used_strat),
                                )
                                .await
                                {
                                    Ok((
                                        tls2,
                                        WsUpgradeOutcome::Upgraded(leftover),
                                        used_strat2,
                                    )) => {
                                        return Ok((
                                            Self {
                                                transport: WsTransportStream::Tls(Box::new(tls2)),
                                                read_buf: leftover,
                                                frag_buf: Vec::new(),
                                                expecting_cont: false,
                                            },
                                            WsRouteWinner::Direct {
                                                gw_ip,
                                                strategy: used_strat2,
                                            },
                                            false,
                                        ));
                                    }
                                    Ok((_, WsUpgradeOutcome::RedirectHost(_), _)) => {
                                        last_err = TransportError::Protocol(
                                            "Too many Telegram WS redirects".to_string(),
                                        );
                                    }
                                    Err(e) => last_err = e,
                                }
                            }
                            Err(e @ TransportError::Io(_))
                            | Err(e @ TransportError::Timeout(_)) => {
                                last_err = e;
                                break;
                            }
                            Err(e) => last_err = e,
                        }
                    }
                }
            }
        }

        // 2. Personal Cloudflare Worker / WS relay fallback when configured (unless already tried in step 0).
        if !tried_custom_relay {
            if let Some(relay) = compat
                .telegram_ws_relay_url
                .as_deref()
                .and_then(parse_telegram_ws_relay_url)
            {
                let relay_pref = match &preferred {
                    Some(WsRouteWinner::CustomRelay { relay_ip, strategy }) => {
                        Some((*relay_ip, *strategy))
                    }
                    _ => None,
                };
                match Self::connect_relay_endpoint(
                    &relay,
                    &domains[0],
                    compat,
                    &ws_tls,
                    timeout,
                    protector,
                    use_desync,
                    relay_pref,
                )
                .await
                {
                    Ok((ws, relay_ip, used_strat)) => {
                        return Ok((
                            ws,
                            WsRouteWinner::CustomRelay {
                                relay_ip,
                                strategy: used_strat,
                            },
                            direct_tcp_blocked,
                        ));
                    }
                    Err(err @ TransportError::TlsCert(_)) => return Err(err),
                    Err(e) => last_err = e,
                }
            }
        }

        // 3. Built-in / user-managed Cloudflare Proxy pool (WS/80 fast-path + Split-SNI WSS/443).
        if compat.telegram_cf_proxy_enabled {
            match Self::connect_cf_proxy_pool(
                dc_id, compat, &ws_tls, timeout, protector, use_desync,
            )
            .await
            {
                Ok((ws, winner)) => return Ok((ws, winner, direct_tcp_blocked)),
                Err(err @ TransportError::TlsCert(_)) => return Err(err),
                Err(e) => last_err = e,
            }
        }

        Err(last_err)
    }

    #[allow(clippy::too_many_arguments)]
    async fn connect_relay_endpoint(
        relay: &TelegramWsRelayEndpoint,
        target_domain: &str,
        compat: &LocalCompatProfile,
        tls_profile: &TlsClientProfile,
        timeout: Duration,
        protector: &dyn SocketProtector,
        use_desync: bool,
        preferred: Option<(IpAddr, Option<DesyncStrategy>)>,
    ) -> Result<(Self, IpAddr, Option<DesyncStrategy>), TransportError> {
        let mut relay_ips = Vec::with_capacity(8);
        if let Some((pref_ip, _)) = preferred {
            if !bootfi_model::is_private_or_lan_ip(pref_ip)
                || crate::wss_relay::allow_test_loopback(pref_ip)
            {
                relay_ips.push(pref_ip);
            }
        }
        if let Ok(ip) = relay.host.parse::<IpAddr>() {
            if (!bootfi_model::is_private_or_lan_ip(ip)
                || crate::wss_relay::allow_test_loopback(ip))
                && !relay_ips.contains(&ip)
            {
                relay_ips.push(ip);
            }
        } else {
            let doh = resolve_ws_fallback_doh_ips(
                std::slice::from_ref(&relay.host),
                tls_profile,
                protector,
            )
            .await;
            for ip in doh {
                if !relay_ips.contains(&ip) {
                    relay_ips.push(ip);
                }
            }
            if relay_ips.is_empty() {
                if let Ok(Ok(addrs)) = tokio::time::timeout(
                    Duration::from_millis(1000),
                    tokio::net::lookup_host((relay.host.as_str(), relay.port)),
                )
                .await
                {
                    for sa in addrs {
                        if !bootfi_model::is_private_or_lan_ip(sa.ip())
                            && !relay_ips.contains(&sa.ip())
                        {
                            relay_ips.push(sa.ip());
                        }
                    }
                }
            }
            for edge_ip in cloudflare_relay_edge_fallbacks(&relay.host, &relay_ips) {
                if !relay_ips.contains(&edge_ip) {
                    relay_ips.push(edge_ip);
                }
            }
        }
        if relay_ips.is_empty() {
            return Err(TransportError::Protocol(format!(
                "Telegram WS relay host {} could not be resolved",
                relay.host
            )));
        }

        let mut ws_tls = tls_profile.clone();
        ws_tls.alpn_http11 = true;

        let request_path = build_ws_relay_request_path(&relay.base_path, target_domain);
        let per_try = timeout
            .max(Duration::from_millis(2200))
            .min(Duration::from_millis(2800));
        let overall_deadline = tokio::time::Instant::now()
            + timeout.clamp(Duration::from_secs(8), Duration::from_secs(18));
        let mut last_err = TransportError::Protocol("Telegram WS relay failed".to_string());

        for ip in relay_ips.into_iter().take(6) {
            if tokio::time::Instant::now() >= overall_deadline {
                break;
            }
            let pref_strat = preferred.and_then(|(pip, ps)| (pip == ip).then_some(ps));
            let candidates = ws_desync_candidates(compat, pref_strat, use_desync);
            let target = SocketAddr::new(ip, relay.port);

            for strat_opt in candidates.into_iter().take(10) {
                let rem = overall_deadline.saturating_duration_since(tokio::time::Instant::now());
                if rem.is_zero() {
                    break;
                }
                let try_timeout = per_try.min(rem);
                let mss = strat_opt.and_then(|s| strategy_tcp_mss(s, compat));
                let win_clamp = strat_opt.and_then(strategy_tcp_window_clamp);
                let tcp = match connect_tcp_protected_with_opts(
                    target,
                    try_timeout,
                    protector,
                    true,
                    mss,
                    win_clamp,
                )
                .await
                {
                    Ok(s) => s,
                    Err(e) => {
                        last_err = e;
                        break;
                    }
                };
                let mut relay_compat = compat.clone();
                if !relay.use_tls {
                    relay_compat.http_host_mix = true;
                }
                let maybe = match strat_opt {
                    Some(strat) => MaybeDesyncStream::Desync(Box::new(
                        DesyncFirstWriteStream::with_strategy(tcp, relay_compat, strat),
                    )),
                    None => MaybeDesyncStream::Plain(tcp),
                };

                let mut transport = if relay.use_tls {
                    match connect_tls_stream(maybe, &relay.host, &ws_tls, try_timeout).await {
                        Ok(t) => WsTransportStream::Tls(Box::new(t)),
                        Err(err @ TransportError::TlsCert(_)) => return Err(err),
                        Err(e) => {
                            last_err = e;
                            continue;
                        }
                    }
                } else {
                    WsTransportStream::Plain(maybe)
                };

                match send_ws_upgrade_handshake_with_path(
                    &mut transport,
                    &relay.host,
                    &request_path,
                    Some(target_domain),
                    try_timeout,
                )
                .await
                {
                    Ok(WsUpgradeOutcome::Upgraded(leftover)) => {
                        return Ok((
                            Self {
                                transport,
                                read_buf: leftover,
                                frag_buf: Vec::new(),
                                expecting_cont: false,
                            },
                            ip,
                            strat_opt,
                        ));
                    }
                    Ok(WsUpgradeOutcome::RedirectHost(h)) => {
                        last_err = TransportError::Protocol(format!("Relay redirected to {h}"));
                    }
                    Err(e) => last_err = e,
                }
            }
        }
        Err(last_err)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn connect(
        dst_ip: IpAddr,
        dc_id: u8,
        is_media: bool,
        compat: &LocalCompatProfile,
        tls_profile: &TlsClientProfile,
        timeout: Duration,
        protector: &dyn SocketProtector,
        use_desync: bool,
    ) -> Result<Self, TransportError> {
        Self::connect_with_winner(
            dst_ip,
            dc_id,
            is_media,
            compat,
            tls_profile,
            timeout,
            protector,
            use_desync,
            false,
            None,
        )
        .await
        .map(|(ws, _, _)| ws)
    }

    pub async fn perform_upgrade(
        mut tls: crate::TlsStream<MaybeDesyncStream>,
        domain: &str,
        timeout: Duration,
    ) -> Result<Self, TransportError> {
        match send_ws_upgrade_handshake(&mut tls, domain, timeout).await? {
            WsUpgradeOutcome::Upgraded(leftover) => Ok(Self {
                transport: WsTransportStream::Tls(Box::new(tls)),
                read_buf: leftover,
                frag_buf: Vec::new(),
                expecting_cont: false,
            }),
            WsUpgradeOutcome::RedirectHost(host) => Err(TransportError::Protocol(format!(
                "Telegram WS redirected to {host}"
            ))),
        }
    }

    pub async fn send_binary(&mut self, data: &[u8]) -> io::Result<()> {
        self.send_frame(0x02, data).await
    }

    pub async fn send_pong(&mut self, data: &[u8]) -> io::Result<()> {
        self.send_frame(0x0a, data).await
    }

    pub async fn send_close(&mut self, data: &[u8]) -> io::Result<()> {
        self.send_frame(0x08, data).await
    }

    async fn send_frame(&mut self, opcode: u8, data: &[u8]) -> io::Result<()> {
        let frame = build_ws_frame(opcode, data);
        self.transport.write_all(&frame).await?;
        self.transport.flush().await
    }

    /// Reads the next WebSocket event cancel-safely (without writing Pong/Close frames).
    pub async fn recv_event(&mut self) -> io::Result<TelegramWsEvent> {
        read_ws_event_from(
            &mut self.transport,
            &mut self.read_buf,
            &mut self.frag_buf,
            &mut self.expecting_cont,
        )
        .await
    }

    /// Reads the next complete application binary payload (`None` on clean Close/EOF).
    pub async fn recv_binary(&mut self) -> io::Result<Option<Vec<u8>>> {
        loop {
            match self.recv_event().await? {
                TelegramWsEvent::Binary(data) => return Ok(Some(data)),
                TelegramWsEvent::Ping(payload) => self.send_pong(&payload).await?,
                TelegramWsEvent::Close(payload) => {
                    let _ = self.send_close(&payload).await;
                    return Ok(None);
                }
                TelegramWsEvent::Eof => return Ok(None),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gateway_ip_selection_prioritizes_overrides_and_dc_relays() {
        let dc2_orig = IpAddr::V4(Ipv4Addr::new(149, 154, 167, 50));
        let dc4_orig = IpAddr::V4(Ipv4Addr::new(149, 154, 167, 91));
        let dc5_orig = IpAddr::V4(Ipv4Addr::new(91, 108, 56, 100));
        let gw = IpAddr::V4(TELEGRAM_WS_PRIMARY_GATEWAY_IP);
        let gw2 = IpAddr::V4(Ipv4Addr::new(149, 154, 167, 99));
        let gw3 = IpAddr::V4(Ipv4Addr::new(149, 154, 175, 205));
        let gw4 = IpAddr::V4(Ipv4Addr::new(91, 108, 56, 130));

        let dc2_list = candidate_gateway_ips(2, dc2_orig);
        assert_eq!(dc2_list[0], gw);
        assert_eq!(dc2_list[1], gw2);
        assert!(dc2_list.contains(&gw3));
        assert!(dc2_list.contains(&gw4));
        assert_eq!(dc2_list.last(), Some(&dc2_orig));

        let dc4_list = candidate_gateway_ips(4, dc4_orig);
        assert_eq!(dc4_list[0], gw);
        assert!(dc4_list.contains(&dc4_orig));

        let dc5_list = candidate_gateway_ips(5, dc5_orig);
        assert_eq!(dc5_list[0], IpAddr::V4(Ipv4Addr::new(149, 154, 170, 100)));
        assert!(!dc5_list.contains(&gw));
        assert!(dc5_list.contains(&gw4));
        assert!(dc5_list.contains(&IpAddr::V4(Ipv4Addr::new(149, 154, 171, 5))));
        assert!(dc5_list.contains(&dc5_orig));

        let dc1_list = candidate_gateway_ips(1, IpAddr::V4(Ipv4Addr::new(149, 154, 175, 50)));
        assert!(!dc1_list.contains(&gw));
        assert!(dc1_list.contains(&IpAddr::V4(Ipv4Addr::new(149, 154, 174, 100))));

        let gw_dedup = candidate_gateway_ips(2, gw);
        assert_eq!(gw_dedup[0], gw);
        assert_eq!(gw_dedup.iter().filter(|&&ip| ip == gw).count(), 1);

        let custom = IpAddr::V4(Ipv4Addr::new(149, 154, 167, 222));
        let overrides = BTreeMap::from([(2u8, custom.to_string())]);
        let overridden = candidate_gateway_ips_with_overrides(2, dc2_orig, &overrides);
        assert_eq!(overridden[0], custom);
        assert_eq!(overridden[1], gw);
        assert!(overridden.contains(&dc2_orig));

        let domains = TelegramWsStream::candidate_domains(2, false);
        assert!(domains.contains(&"kws2.web.telegram.org".to_string()));
        assert!(domains.contains(&"zws2.web.telegram.org".to_string()));
        assert!(domains.contains(&"venus.web.telegram.org".to_string()));
    }

    #[test]
    fn ipv6_and_nat64_telegram_dc_detection_and_mapping() {
        let dc1_v6 = IpAddr::V6(Ipv6Addr::new(
            0x2001, 0x0b28, 0xf23d, 0xf001, 0, 0, 0, 0x000a,
        ));
        let dc2_v6_media = IpAddr::V6(Ipv6Addr::new(
            0x2001, 0x067c, 0x04e8, 0xf002, 0, 0, 0, 0x000e,
        ));
        let dc3_v6 = IpAddr::V6(Ipv6Addr::new(
            0x2001, 0x0b28, 0xf23d, 0xf003, 0, 0, 0, 0x000a,
        ));
        let dc4_v6 = IpAddr::V6(Ipv6Addr::new(
            0x2001, 0x067c, 0x04e8, 0xf004, 0, 0, 0, 0x000a,
        ));
        let dc5_v6 = IpAddr::V6(Ipv6Addr::new(
            0x2001, 0x0b28, 0xf23f, 0xf005, 0, 0, 0, 0x000a,
        ));
        let nat64_dc2 = IpAddr::V6(Ipv6Addr::new(
            0x0064,
            0xff9b,
            0,
            0,
            0,
            0,
            (149 << 8) | 154,
            (167 << 8) | 50,
        ));
        let non_tg = IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888));

        for ip in [dc1_v6, dc2_v6_media, dc3_v6, dc4_v6, dc5_v6, nat64_dc2] {
            assert!(is_telegram_dc_ip(ip));
        }
        assert!(!is_telegram_dc_ip(non_tg));
        assert_eq!(telegram_ip_to_dc(dc1_v6), Some((1, false)));
        assert_eq!(telegram_ip_to_dc(dc2_v6_media), Some((2, true)));
        assert_eq!(telegram_ip_to_dc(dc3_v6), Some((3, false)));
        assert_eq!(telegram_ip_to_dc(dc4_v6), Some((4, false)));
        assert_eq!(telegram_ip_to_dc(dc5_v6), Some((5, false)));
        assert_eq!(telegram_ip_to_dc(nat64_dc2), Some((2, false)));
        assert_eq!(telegram_ip_to_dc(non_tg), None);
    }

    #[test]
    fn candidate_gateway_ips_includes_v6_only_for_ipv6_dst() {
        let dc2_v4 = IpAddr::V4(Ipv4Addr::new(149, 154, 167, 50));
        let v4_list = candidate_gateway_ips(2, dc2_v4);
        assert!(v4_list.iter().all(|ip| ip.is_ipv4()));

        let dc2_v6 = IpAddr::V6(Ipv6Addr::new(
            0x2001, 0x067c, 0x04e8, 0xf002, 0, 0, 0, 0x000a,
        ));
        let v6_list = candidate_gateway_ips(2, dc2_v6);
        assert!(v6_list[0].is_ipv4());
        assert!(v6_list.contains(&dc2_v6));
    }

    #[test]
    fn ws_desync_candidates_prioritizes_cached_and_telegram_override() {
        let mut compat = LocalCompatProfile {
            desync_mode: TcpDesyncMode::Split,
            ..LocalCompatProfile::default()
        };
        compat
            .sni_strategy_map
            .insert("telegram".to_string(), TcpDesyncMode::Oob);

        assert_eq!(ws_desync_candidates(&compat, None, false), vec![None]);

        let list = ws_desync_candidates(&compat, Some(Some(DesyncStrategy::MssSplitSni)), true);
        assert_eq!(list[0], Some(DesyncStrategy::MssSplitSni));
        assert_eq!(list[1], Some(DesyncStrategy::RawOobSni));
        assert_eq!(list[2], None);
        assert!(list.contains(&Some(DesyncStrategy::MultiSplitSniTlsRec)));
        // Deduplicated
        let unique_count = list.len();
        for i in 0..unique_count {
            for j in (i + 1)..unique_count {
                assert_ne!(list[i], list[j]);
            }
        }
    }

    #[test]
    fn ws_fail_cache_winner_roundtrip_and_clear() {
        let cache = TelegramWsFailCache::default();
        let gw = IpAddr::V4(TELEGRAM_WS_PRIMARY_GATEWAY_IP);
        let direct_win = WsRouteWinner::Direct {
            gw_ip: gw,
            strategy: Some(DesyncStrategy::RawOobSni),
        };
        assert_eq!(cache.preferred_winner(7, 2, false), None);
        cache.record_winner(7, 2, false, direct_win.clone());
        assert_eq!(cache.preferred_winner(7, 2, false), Some(direct_win));
        assert_eq!(cache.preferred_winner(7, 2, true), None);
        cache.clear_winner(7, 2, false);
        assert_eq!(cache.preferred_winner(7, 2, false), None);

        let cf_win = WsRouteWinner::CfProxy {
            domain: "pclead.co.uk".to_string(),
            edge_ip: IpAddr::V4(Ipv4Addr::new(162, 159, 136, 232)),
            port: 80,
            use_tls: false,
            strategy: None,
        };
        cache.record_winner(7, 4, false, cf_win.clone());
        assert_eq!(cache.preferred_winner(7, 4, false), Some(cf_win));

        assert!(!cache.is_direct_blocked(7));
        cache.mark_direct_blocked(7, Duration::from_secs(60));
        assert!(cache.is_direct_blocked(7));

        cache.clear();
        assert_eq!(cache.preferred_winner(7, 4, false), None);
        assert!(!cache.is_direct_blocked(7));
    }

    #[test]
    fn fail_cache_tolerates_single_glitch_and_clears_on_success() {
        let cache = TelegramWsFailCache::default();
        assert!(!cache.is_cooling_down(1, 2, false));
        cache.record_failure(1, 2, false);
        assert!(!cache.is_cooling_down(1, 2, false));
        cache.record_failure(1, 2, false);
        assert!(cache.is_cooling_down(1, 2, false));
        cache.record_success(1, 2, false);
        assert!(!cache.is_cooling_down(1, 2, false));
    }

    #[test]
    fn mtproto_init_preserves_pipelined_trailing_frame_for_splitter() -> Result<(), &'static str> {
        let key = [0x11u8; 32];
        let iv = [0x22u8; 16];
        let mut init = [0u8; 64];
        init[8..40].copy_from_slice(&key);
        init[40..56].copy_from_slice(&iv);
        let mut cipher = Aes256Ctr::new(&key, &iv);
        let ks = cipher.keystream_bytes(64);
        // Plaintext tag 0xefefefef + dc 0 (unset -> patch from dst_ip)
        let mut plain_tail = [0u8; 8];
        plain_tail[0..4].copy_from_slice(&[0xef, 0xef, 0xef, 0xef]);
        for i in 0..8 {
            init[56 + i] = plain_tail[i] ^ ks[56 + i];
        }
        // Pipelined first abridged frame [0x01, a, b, c, d] immediately following 64B init.
        let mut first_msg = vec![0x01u8, 10, 20, 30, 40];
        cipher.apply_keystream(&mut first_msg);

        let mut combined = init.to_vec();
        combined.extend_from_slice(&first_msg);

        let mut info =
            parse_and_patch_mtproto_init(&combined, IpAddr::V4(Ipv4Addr::new(149, 154, 167, 50)))
                .ok_or("expected valid mtproto init")?;
        assert_eq!(info.dc_id, 2);
        assert_eq!(info.patched_init.len(), combined.len());
        let mut sp = info.splitter.take().ok_or("expected abridged splitter")?;
        let frames = sp.split_chunk(&info.patched_init[64..]);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].len(), 5);
        Ok(())
    }

    #[test]
    fn relay_url_parser_and_path_builder_handle_variants() {
        let ep1 = parse_telegram_ws_relay_url("https://tg.example.workers.dev/")
            .unwrap_or_else(|| panic!("expected valid https relay"));
        assert_eq!(
            ep1,
            TelegramWsRelayEndpoint {
                use_tls: true,
                host: "tg.example.workers.dev".to_string(),
                port: 443,
                base_path: "/apiws".to_string(),
            }
        );
        let ep2 = parse_telegram_ws_relay_url("ws://127.0.0.1:8080/custom")
            .unwrap_or_else(|| panic!("expected valid ws relay"));
        assert_eq!(
            ep2,
            TelegramWsRelayEndpoint {
                use_tls: false,
                host: "127.0.0.1".to_string(),
                port: 8080,
                base_path: "/custom".to_string(),
            }
        );
        assert!(parse_telegram_ws_relay_url("ftp://bad.host").is_none());
        assert!(parse_telegram_ws_relay_url("  ").is_none());
        assert_eq!(
            build_ws_relay_request_path("/apiws", "kws2.web.telegram.org"),
            "/apiws?dst=kws2.web.telegram.org"
        );
        assert_eq!(
            build_ws_relay_request_path("/apiws?v=2", "kws4.web.telegram.org"),
            "/apiws?v=2&dst=kws4.web.telegram.org"
        );
    }

    fn extract_ws_key_from_request(req: &str) -> String {
        req.lines()
            .find_map(|line| {
                let (k, v) = line.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("sec-websocket-key")
                    .then(|| v.trim().to_string())
            })
            .unwrap_or_default()
    }

    #[tokio::test]
    async fn plain_ws_relay_upgrade_and_binary_frame_work_over_loopback() -> io::Result<()> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await?;
            let mut buf = vec![0u8; 1024];
            let n = sock.read(&mut buf).await?;
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            assert!(req.starts_with("GET /apiws?dst=kws2.web.telegram.org HTTP/1.1"));
            assert!(req
                .to_ascii_lowercase()
                .contains("x-target-host: kws2.web.telegram.org"));
            let key = extract_ws_key_from_request(&req);
            let accept = compute_ws_accept_key(&key);
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\n\
                 Upgrade: websocket\r\n\
                 Connection: Upgrade\r\n\
                 Sec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            sock.write_all(resp.as_bytes()).await?;
            // Unmasked server-to-client binary WebSocket frame [0x82, 0x04, 'p', 'o', 'n', 'g']
            sock.write_all(&[0x82, 0x04, b'p', b'o', b'n', b'g'])
                .await?;
            sock.flush().await?;
            Ok::<(), io::Error>(())
        });

        let relay = TelegramWsRelayEndpoint {
            use_tls: false,
            host: "127.0.0.1".to_string(),
            port: addr.port(),
            base_path: "/apiws".to_string(),
        };
        let compat = LocalCompatProfile::default();
        let (mut ws, gw_ip, _) = TelegramWsStream::connect_relay_endpoint(
            &relay,
            "kws2.web.telegram.org",
            &compat,
            &TlsClientProfile::default(),
            Duration::from_millis(1500),
            &crate::socket::NoopProtector,
            false,
            None,
        )
        .await
        .map_err(|e| io::Error::other(e.to_string()))?;

        assert_eq!(gw_ip, addr.ip());
        ws.send_binary(b"ping").await?;
        let reply = ws.recv_binary().await?;
        assert_eq!(reply.as_deref(), Some(&b"pong"[..]));
        srv.await.map_err(io::Error::other)??;
        Ok(())
    }

    #[tokio::test]
    async fn forged_101_without_valid_sec_websocket_accept_is_rejected() -> io::Result<()> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await?;
            let mut buf = vec![0u8; 1024];
            let _ = sock.read(&mut buf).await?;
            sock.write_all(
                b"HTTP/1.1 101 Switching Protocols\r\n\
                  Upgrade: websocket\r\n\
                  Connection: Upgrade\r\n\
                  Sec-WebSocket-Accept: INVALID_FORGED_ACCEPT\r\n\r\n",
            )
            .await?;
            sock.flush().await?;
            Ok::<(), io::Error>(())
        });

        let mut tcp = TcpStream::connect(addr).await?;
        let res = probe_telegram_ws_upgrade_minimal(
            &mut tcp,
            "kws2.pclead.co.uk",
            "/apiws",
            Duration::from_millis(1000),
        )
        .await;
        match res {
            Err(err) => assert!(err.to_string().contains("Sec-WebSocket-Accept")),
            Ok(()) => return Err(io::Error::other("forged Sec-WebSocket-Accept must fail")),
        }
        srv.await.map_err(io::Error::other)??;
        Ok(())
    }

    #[tokio::test]
    async fn minimal_ws_handshake_omits_telegram_origin_and_verifies_accept() -> io::Result<()> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await?;
            let mut buf = vec![0u8; 1024];
            let n = sock.read(&mut buf).await?;
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            assert!(req.starts_with("GET /apiws HTTP/1.1"));
            assert!(req.contains("Host: kws2.pclead.co.uk\r\n"));
            assert!(!req.to_ascii_lowercase().contains("origin:"));
            let key = extract_ws_key_from_request(&req);
            let accept = compute_ws_accept_key(&key);
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\n\
                 Upgrade: websocket\r\n\
                 Connection: Upgrade\r\n\
                 Sec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            sock.write_all(resp.as_bytes()).await?;
            sock.flush().await?;
            Ok::<(), io::Error>(())
        });

        let mut tcp = TcpStream::connect(addr).await?;
        probe_telegram_ws_upgrade_minimal(
            &mut tcp,
            "kws2.pclead.co.uk",
            "/apiws",
            Duration::from_millis(1000),
        )
        .await
        .map_err(|e| io::Error::other(e.to_string()))?;
        srv.await.map_err(io::Error::other)??;
        Ok(())
    }

    #[test]
    fn rfc6455_accept_vector_matches_spec() {
        assert_eq!(
            compute_ws_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
        let ok_head = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: WebSocket\r\nConnection: keep-alive, Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";
        assert!(verify_ws_upgrade_headers(
            ok_head,
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        ));
        assert!(!verify_ws_upgrade_headers(ok_head, "wrong"));
    }

    #[test]
    fn cf_domain_decoder_normalizer_and_host_work() {
        assert_eq!(decode_shifted_cf_domain("virkgj.com"), "pclead.co.uk");
        assert_eq!(decode_shifted_cf_domain("vmmzovy.com"), "offshor.co.uk");
        let builtins = builtin_cf_proxy_domains();
        assert_eq!(builtins.len(), 20);
        assert_eq!(builtins[0], "pclead.co.uk");

        assert_eq!(
            normalize_cf_proxy_domain("https://Example-CF.co.uk/apiws"),
            Some("example-cf.co.uk".to_string())
        );
        assert!(normalize_cf_proxy_domain("162.159.136.232").is_none());
        assert!(normalize_cf_proxy_domain("kws2.web.telegram.org").is_none());

        assert_eq!(cf_proxy_host(2, "pclead.co.uk"), "kws2.pclead.co.uk");
        assert_eq!(cf_proxy_host(203, "pclead.co.uk"), "kws2.pclead.co.uk");
    }

    #[test]
    fn cf_proxy_pool_prioritizes_manual_and_cools_down_failures() {
        let pool = CfProxyPool::new();
        let list = pool.select_candidates(2, &["custom-cf.example.org".to_string()]);
        assert_eq!(list[0], ("custom-cf.example.org".to_string(), true));
        assert_eq!(list[1].0, "pclead.co.uk");

        assert!(!pool.is_cooling_down(2, "pclead.co.uk"));
        pool.record_failure(2, "pclead.co.uk", CfFailureKind::RateLimit429);
        assert!(pool.is_cooling_down(2, "pclead.co.uk"));

        let list2 = pool.select_candidates(2, &[]);
        assert_ne!(list2[0].0, "pclead.co.uk");

        pool.record_success(2, "pclead.co.uk", 220);
        assert!(!pool.is_cooling_down(2, "pclead.co.uk"));
    }

    #[test]
    fn extended_telegram_dc_ips_and_dc203_patching_work() -> Result<(), &'static str> {
        for (ip_str, exp_dc) in [
            ("149.154.175.55", 1u8),
            ("149.154.167.35", 2u8),
            ("149.154.167.36", 2u8),
            ("91.105.192.100", 2u8),
            ("91.108.56.198", 5u8),
            ("2a0a:f280:203:a:5000::100", 2u8),
        ] {
            let ip: IpAddr = ip_str.parse().map_err(|_| "invalid test IP literal")?;
            assert!(is_telegram_dc_ip(ip), "expected DC IP for {ip_str}");
            assert_eq!(telegram_ip_to_dc(ip), Some((exp_dc, false)));
        }

        // DC203 obfuscated2 init must patch DC bytes [60..62] to DC2 for WS compatibility.
        let key = [0x33u8; 32];
        let iv = [0x44u8; 16];
        let mut init = [0u8; 64];
        init[8..40].copy_from_slice(&key);
        init[40..56].copy_from_slice(&iv);
        let mut cipher = Aes256Ctr::new(&key, &iv);
        let ks = cipher.keystream_bytes(64);
        let mut plain_tail = [0u8; 8];
        plain_tail[0..4].copy_from_slice(&[0xef, 0xef, 0xef, 0xef]);
        plain_tail[4..6].copy_from_slice(&203i16.to_le_bytes());
        for i in 0..8 {
            init[56 + i] = plain_tail[i] ^ ks[56 + i];
        }
        let info =
            parse_and_patch_mtproto_init(&init, IpAddr::V4(Ipv4Addr::new(91, 105, 192, 100)))
                .ok_or("DC203 init should parse")?;
        assert_eq!(info.dc_id, 2);
        let patched_dc = i16::from_le_bytes([
            info.patched_init[60] ^ ks[60],
            info.patched_init[61] ^ ks[61],
        ]);
        assert_eq!(patched_dc, 2);
        Ok(())
    }

    #[test]
    fn cloudflare_edge_and_mtproto_dc_fallback_cover_mobile_paths() {
        let edges = cloudflare_relay_edge_fallbacks("tg.example.workers.dev", &[]);
        assert!(edges.contains(&IpAddr::V4(Ipv4Addr::new(162, 159, 136, 232))));
        assert!(edges.contains(&IpAddr::V4(Ipv4Addr::new(104, 16, 132, 229))));

        let non_cf = cloudflare_relay_edge_fallbacks(
            "relay.example.org",
            &[IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
        );
        assert!(non_cf.is_empty());

        let dc2_sa = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(149, 154, 167, 50)), 443);
        let fb = telegram_dc_mtproto_fallback_addrs(2, dc2_sa);
        assert_eq!(fb[0], SocketAddr::new(dc2_sa.ip(), 5222));
        assert_eq!(fb[1], SocketAddr::new(dc2_sa.ip(), 80));
        assert!(fb.iter().any(|sa| sa.is_ipv6() && sa.port() == 443));
        assert!(fb
            .iter()
            .any(|sa| sa.ip() == IpAddr::V4(Ipv4Addr::new(149, 154, 167, 51))));
    }

    fn build_mock_res_pq_frame(nonce: &[u8; 16]) -> Vec<u8> {
        let mut body = vec![0u8; 40];
        // auth_key_id = 0 [0..8], msg_id [8..16], msg_data_len = 20 [16..20]
        body[16..20].copy_from_slice(&20u32.to_le_bytes());
        body[20..24].copy_from_slice(&0x0516_2463u32.to_le_bytes());
        body[24..40].copy_from_slice(nonce);
        let mut framed = Vec::with_capacity(41);
        framed.push((body.len() / 4) as u8);
        framed.extend_from_slice(&body);
        framed
    }

    fn server_decrypt_init_and_req_pq(
        init: &[u8; 64],
        req: &[u8],
    ) -> Result<([u8; 16], Aes256Ctr), &'static str> {
        let mut dec_key = [0u8; 32];
        let mut dec_iv = [0u8; 16];
        dec_key.copy_from_slice(&init[8..40]);
        dec_iv.copy_from_slice(&init[40..56]);
        let mut c2s = Aes256Ctr::new(&dec_key, &dec_iv);
        let mut skip = [0u8; 64];
        c2s.apply_keystream(&mut skip);
        let mut plain = req.to_vec();
        c2s.apply_keystream(&mut plain);
        if plain.len() != 41 || plain[0] != 0x0a {
            return Err("invalid req_pq_multi length");
        }
        let ctor = u32::from_le_bytes([plain[21], plain[22], plain[23], plain[24]]);
        if ctor != 0xbe7e_8ef1 {
            return Err("invalid constructor");
        }
        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&plain[25..41]);

        let mut rev = [0u8; 48];
        for i in 0..48 {
            rev[i] = init[55 - i];
        }
        let mut s2c_key = [0u8; 32];
        let mut s2c_iv = [0u8; 16];
        s2c_key.copy_from_slice(&rev[..32]);
        s2c_iv.copy_from_slice(&rev[32..48]);
        Ok((nonce, Aes256Ctr::new(&s2c_key, &s2c_iv)))
    }

    #[tokio::test]
    async fn mtproto_req_pq_multi_roundtrip_over_tcp_verifies_res_pq_and_rejects_bad_nonce_or_eof(
    ) -> Result<(), Box<dyn std::error::Error>> {
        use tokio::net::{TcpListener, TcpStream};

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;

        #[derive(Clone, Copy)]
        enum Mode {
            Valid,
            BadNonce,
            EofZeroBytes,
            Error404,
        }

        for mode in [
            Mode::Valid,
            Mode::BadNonce,
            Mode::EofZeroBytes,
            Mode::Error404,
        ] {
            let (client_res, accept_res) =
                tokio::join!(TcpStream::connect(addr), listener.accept());
            let mut client = client_res?;
            let (mut sock, _) = accept_res?;
            let srv = tokio::spawn(async move {
                if matches!(mode, Mode::EofZeroBytes) {
                    let _ = sock.shutdown().await;
                    return;
                }
                let mut buf = [0u8; 105];
                if sock.read_exact(&mut buf).await.is_err() {
                    return;
                }
                let mut init = [0u8; 64];
                init.copy_from_slice(&buf[..64]);
                let Ok((mut nonce, mut s2c)) = server_decrypt_init_and_req_pq(&init, &buf[64..])
                else {
                    return;
                };
                let mut resp = match mode {
                    Mode::Valid => build_mock_res_pq_frame(&nonce),
                    Mode::BadNonce => {
                        nonce[0] ^= 0xff;
                        build_mock_res_pq_frame(&nonce)
                    }
                    Mode::Error404 => {
                        let mut f = vec![1u8];
                        f.extend_from_slice(&(-404i32).to_le_bytes());
                        f
                    }
                    Mode::EofZeroBytes => Vec::new(),
                };
                s2c.apply_keystream(&mut resp);
                let _ = sock.write_all(&resp).await;
                let _ = sock.flush().await;
            });
            let res = verify_mtproto_over_tcp(&mut client, 2, Duration::from_millis(800)).await;
            let _ = srv.await;
            match mode {
                Mode::Valid => assert!(res.is_ok(), "expected Ok on valid resPQ, got {res:?}"),
                Mode::BadNonce | Mode::EofZeroBytes | Mode::Error404 => {
                    assert!(res.is_err(), "expected Err on broken MTProto response");
                }
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn mtproto_ws_e2e_verifies_res_pq_and_rejects_101_without_mtproto(
    ) -> Result<(), Box<dyn std::error::Error>> {
        use tokio::net::{TcpListener, TcpStream};

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;

        for send_mtproto in [false, true] {
            let (client_res, accept_res) =
                tokio::join!(TcpStream::connect(addr), listener.accept());
            let mut client = client_res?;
            let (mut sock, _) = accept_res?;
            let srv = tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut tmp = [0u8; 512];
                while !raw.windows(4).any(|w| w == b"\r\n\r\n") {
                    let Ok(n) = sock.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    raw.extend_from_slice(&tmp[..n]);
                }
                let req = String::from_utf8_lossy(&raw);
                let ws_key = req
                    .lines()
                    .find_map(|l| {
                        l.split_once(':')
                            .filter(|(k, _)| k.eq_ignore_ascii_case("sec-websocket-key"))
                            .map(|(_, v)| v.trim().to_string())
                    })
                    .unwrap_or_default();
                let accept = compute_ws_accept_key(&ws_key);
                let rsp = format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                );
                if sock.write_all(rsp.as_bytes()).await.is_err() {
                    return;
                }
                if !send_mtproto {
                    let _ = sock.shutdown().await;
                    return;
                }
                let mut read_buf = Vec::new();
                let mut frag_buf = Vec::new();
                let mut exp_cont = false;
                let Ok(TelegramWsEvent::Binary(init_bytes)) =
                    read_ws_event_from(&mut sock, &mut read_buf, &mut frag_buf, &mut exp_cont)
                        .await
                else {
                    return;
                };
                let Ok(TelegramWsEvent::Binary(req_bytes)) =
                    read_ws_event_from(&mut sock, &mut read_buf, &mut frag_buf, &mut exp_cont)
                        .await
                else {
                    return;
                };
                if init_bytes.len() != 64 {
                    return;
                }
                let mut init = [0u8; 64];
                init.copy_from_slice(&init_bytes);
                let Ok((nonce, mut s2c)) = server_decrypt_init_and_req_pq(&init, &req_bytes) else {
                    return;
                };
                let mut resp = build_mock_res_pq_frame(&nonce);
                s2c.apply_keystream(&mut resp);
                // Unmasked server -> client RFC 6455 binary frame
                let mut frame = vec![0x82u8, resp.len() as u8];
                frame.extend_from_slice(&resp);
                let _ = sock.write_all(&frame).await;
                let _ = sock.flush().await;
            });
            let res = probe_telegram_ws_e2e_over_stream(
                &mut client,
                "kws2.web.telegram.org",
                "/apiws",
                None,
                2,
                Duration::from_millis(800),
            )
            .await;
            let _ = srv.await;
            if send_mtproto {
                assert!(
                    res.is_ok(),
                    "expected Ok on valid WS+MTProto resPQ, got {res:?}"
                );
            } else {
                assert!(res.is_err(), "HTTP 101 without MTProto must be rejected");
            }
        }
        Ok(())
    }

    #[test]
    fn regression_mtproto_abridged_quick_ack_and_split_ext_header() {
        let key = [0x42u8; 32];
        let iv = [0x24u8; 16];
        let mut enc = Aes256Ctr::new(&key, &iv);
        let _ = enc.keystream_bytes(64);
        let mut splitter = MtprotoAbridgedSplitter::from_keystream_post_init(&key, &iv);

        // Quick-ACK flag (0x80) on a 1-word (4-byte) abridged packet => total 5 bytes.
        let mut pkt1 = vec![0x81u8, 0xaa, 0xbb, 0xcc, 0xdd];
        // Extended 0x7f header split across two chunks: 2 words (8 bytes payload).
        let mut pkt2 = vec![0x7fu8, 0x02, 0x00, 0x00, 1, 2, 3, 4, 5, 6, 7, 8];
        let mut stream = Vec::new();
        stream.append(&mut pkt1);
        stream.append(&mut pkt2);
        enc.apply_keystream(&mut stream);

        let part1 = splitter.split_chunk(&stream[..7]);
        assert_eq!(part1.len(), 2);
        assert_eq!(part1[0].len(), 5);
        assert_eq!(part1[1].len(), 2);
        let part2 = splitter.split_chunk(&stream[7..]);
        assert_eq!(part2.len(), 1);
        assert_eq!(part2[0].len(), 10);
    }

    #[test]
    fn regression_ws_desync_candidates_respects_tls_record_split_flag() {
        let compat = LocalCompatProfile {
            tls_record_split: false,
            desync_mode: TcpDesyncMode::HybridTlsRecOob,
            ..LocalCompatProfile::default()
        };
        let cands = ws_desync_candidates(&compat, None, true);
        assert!(cands
            .iter()
            .flatten()
            .all(|s| { !crate::local_compat::strategy_uses_tls_record_split(*s) }));
    }
}
