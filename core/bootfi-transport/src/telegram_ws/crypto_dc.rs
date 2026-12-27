use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

// Clean-room FIPS-197 AES-256-CTR implementation for MTProto obfuscated2 framing.

#[rustfmt::skip]
pub(super) const SBOX: [u8; 256] = [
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

pub(super) const RCON: [u8; 8] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80];

#[inline]
pub(super) fn xtime(x: u8) -> u8 {
    let shifted = x << 1;
    if (x & 0x80) != 0 {
        shifted ^ 0x1b
    } else {
        shifted
    }
}

pub(super) fn expand_aes256_key(key: &[u8; 32]) -> [[u8; 16]; 15] {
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

pub(super) fn aes256_encrypt_block(round_keys: &[[u8; 16]; 15], input: &[u8; 16]) -> [u8; 16] {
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

    pub(super) fn increment_counter(&mut self) {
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
