use crate::error::TransportError;
use bootfi_model::AmneziaWgConfig;
use rand::Rng as _;
use std::time::{SystemTime, UNIX_EPOCH};

pub(super) const WG_TYPE_INIT: u32 = 1;
pub(super) const WG_TYPE_RESP: u32 = 2;
pub(super) const WG_TYPE_COOKIE: u32 = 3;
pub(super) const WG_TYPE_DATA: u32 = 4;

pub(super) const WG_INIT_LEN: usize = 148;
pub(super) const WG_RESP_LEN: usize = 92;
pub(super) const WG_COOKIE_LEN: usize = 64;
pub(super) const WG_DATA_MIN_LEN: usize = 32;

pub(super) fn read_le_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset + 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

pub(super) fn header_matches(val: u32, lo: u32, hi: Option<u32>) -> bool {
    let max = hi.unwrap_or(lo);
    (lo..=max).contains(&val)
}

pub(super) fn pick_header(lo: u32, hi: Option<u32>, rng: &mut impl rand::Rng) -> u32 {
    let max = hi.unwrap_or(lo).max(lo);
    if max == lo {
        lo
    } else {
        rng.gen_range(lo..=max)
    }
}

/// Evaluates an AmneziaWG 2.0/3.1 CPS (`Custom Protocol Signature`) expression for `I1..=I5`.
/// Supports `<b 0xHEX>`, `<t>` (Unix u32 BE), `<r N>`, `<rc N>`, and `<rd N>`.
pub fn build_awg_cps_packet(expr: &str) -> Result<Vec<u8>, TransportError> {
    let mut rest = expr.trim();
    if rest.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::with_capacity(128);
    let mut rng = rand::thread_rng();
    while !rest.is_empty() {
        let Some(after_lt) = rest.strip_prefix('<') else {
            return Err(TransportError::InvalidConfig(
                "malformed AWG CPS tag".to_string(),
            ));
        };
        let Some(gt) = after_lt.find('>') else {
            return Err(TransportError::InvalidConfig(
                "unclosed AWG CPS tag".to_string(),
            ));
        };
        let tag = after_lt[..gt].trim();
        rest = after_lt[gt + 1..].trim_start();

        static CPS_COUNTER: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let parts: Vec<&str> = tag.split_whitespace().collect();
        match parts.as_slice() {
            ["t"] => {
                let secs = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs() as u32)
                    .unwrap_or(0);
                out.extend_from_slice(&secs.to_be_bytes());
            }
            ["c"] => {
                let ctr = CPS_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                out.extend_from_slice(&ctr.to_be_bytes());
            }
            ["b", hex_raw] => {
                let h = hex_raw
                    .strip_prefix("0x")
                    .or_else(|| hex_raw.strip_prefix("0X"))
                    .unwrap_or(hex_raw);
                if h.is_empty() || h.len() > 2800 || h.len() % 2 != 0 {
                    return Err(TransportError::InvalidConfig(
                        "AWG CPS <b> hex literal exceeds maximum allowed length".to_string(),
                    ));
                }
                let bytes = hex::decode(h).map_err(|_| {
                    TransportError::InvalidConfig(
                        "invalid hex bytes in AWG CPS <b> tag".to_string(),
                    )
                })?;
                out.extend_from_slice(&bytes);
            }
            ["rc", n_raw] => {
                let n = n_raw.parse::<usize>().map_err(|_| {
                    TransportError::InvalidConfig("invalid count in AWG CPS <rc> tag".to_string())
                })?;
                if n == 0 || n > 1400 {
                    return Err(TransportError::InvalidConfig(
                        "AWG CPS <rc> count must be between 1 and 1400".to_string(),
                    ));
                }
                if out.len().saturating_add(n) > 1400 {
                    return Err(TransportError::InvalidConfig(
                        "AWG CPS signature packet exceeds 1400 bytes".to_string(),
                    ));
                }
                for _ in 0..n {
                    let c = if rng.gen_bool(0.5) {
                        rng.gen_range(b'A'..=b'Z')
                    } else {
                        rng.gen_range(b'a'..=b'z')
                    };
                    out.push(c);
                }
            }
            ["rd", n_raw] => {
                let n = n_raw.parse::<usize>().map_err(|_| {
                    TransportError::InvalidConfig("invalid count in AWG CPS <rd> tag".to_string())
                })?;
                if n == 0 || n > 1400 {
                    return Err(TransportError::InvalidConfig(
                        "AWG CPS <rd> count must be between 1 and 1400".to_string(),
                    ));
                }
                if out.len().saturating_add(n) > 1400 {
                    return Err(TransportError::InvalidConfig(
                        "AWG CPS signature packet exceeds 1400 bytes".to_string(),
                    ));
                }
                for _ in 0..n {
                    out.push(rng.gen_range(b'0'..=b'9'));
                }
            }
            ["r", n_raw] => {
                let n = n_raw.parse::<usize>().map_err(|_| {
                    TransportError::InvalidConfig("invalid count in AWG CPS <r> tag".to_string())
                })?;
                if n == 0 || n > 1400 {
                    return Err(TransportError::InvalidConfig(
                        "AWG CPS <r> count must be between 1 and 1400".to_string(),
                    ));
                }
                if out.len().saturating_add(n) > 1400 {
                    return Err(TransportError::InvalidConfig(
                        "AWG CPS signature packet exceeds 1400 bytes".to_string(),
                    ));
                }
                let start = out.len();
                out.resize(start + n, 0);
                rng.fill(&mut out[start..]);
            }
            _ => {
                return Err(TransportError::InvalidConfig(format!(
                    "unsupported AWG CPS tag '<{tag}>'"
                )));
            }
        }
        if out.len() > 1400 {
            return Err(TransportError::InvalidConfig(
                "AWG CPS signature packet exceeds 1400 bytes".to_string(),
            ));
        }
    }
    Ok(out)
}

pub(super) fn validate_awg_params(awg: &AmneziaWgConfig) -> Result<(), TransportError> {
    if awg.jc > 128 {
        return Err(TransportError::InvalidConfig(
            "AmneziaWG Jc must be between 0 and 128".to_string(),
        ));
    }
    if awg.jmax > 1280 || awg.jmin > awg.jmax {
        return Err(TransportError::InvalidConfig(
            "AmneziaWG Jmin/Jmax must satisfy 0 <= Jmin <= Jmax <= 1280".to_string(),
        ));
    }
    if awg.jc > 0 && awg.jmax == 0 {
        return Err(TransportError::InvalidConfig(
            "AmneziaWG Jmax must be >= 1 when Jc > 0".to_string(),
        ));
    }
    if awg.s1 > 1132 || awg.s2 > 1188 || awg.s3 > 1188 || awg.s4 > 1188 {
        return Err(TransportError::InvalidConfig(
            "AmneziaWG S1–S4 exceed MTU limits".to_string(),
        ));
    }
    if awg.s1.saturating_add(56) == awg.s2 {
        return Err(TransportError::InvalidConfig(
            "AmneziaWG S1 + 56 must not equal S2".to_string(),
        ));
    }
    if awg.s3 > 0 && awg.s1.saturating_add(84) == awg.s3 {
        return Err(TransportError::InvalidConfig(
            "AmneziaWG S1 + 84 must not equal S3".to_string(),
        ));
    }
    if awg.s3 > 0 && awg.s2.saturating_add(28) == awg.s3 {
        return Err(TransportError::InvalidConfig(
            "AmneziaWG S2 + 28 must not equal S3".to_string(),
        ));
    }
    let mut ranges = [
        (awg.h1, awg.h1_max.unwrap_or(awg.h1)),
        (awg.h2, awg.h2_max.unwrap_or(awg.h2)),
        (awg.h3, awg.h3_max.unwrap_or(awg.h3)),
        (awg.h4, awg.h4_max.unwrap_or(awg.h4)),
    ];
    if ranges.iter().any(|&(lo, hi)| lo == 0 || hi < lo) {
        return Err(TransportError::InvalidConfig(
            "AmneziaWG H1–H4 magic headers/ranges must be non-zero with max >= min".to_string(),
        ));
    }
    ranges.sort_unstable();
    if ranges.windows(2).any(|w| w[1].0 <= w[0].1) {
        return Err(TransportError::InvalidConfig(
            "AmneziaWG H1–H4 magic header ranges must not overlap".to_string(),
        ));
    }
    for cps in [
        awg.i1.as_deref(),
        awg.i2.as_deref(),
        awg.i3.as_deref(),
        awg.i4.as_deref(),
        awg.i5.as_deref(),
    ] {
        if let Some(expr) = cps.map(str::trim).filter(|s| !s.is_empty()) {
            let _ = build_awg_cps_packet(expr)?;
        }
    }
    Ok(())
}

/// Applies AmneziaWG (AWG 1.0 / 2.0 / 3.1) header substitution (static or range-randomized)
/// and `S1..=S4` random prefix padding to a WireGuard packet.
pub fn obfuscate_wg_packet(wg_pkt: &[u8], awg: &AmneziaWgConfig) -> Vec<u8> {
    let Some(msg_type) = read_le_u32(wg_pkt, 0) else {
        return wg_pkt.to_vec();
    };
    let mut rng = rand::thread_rng();
    match msg_type {
        WG_TYPE_INIT => {
            let s1 = usize::from(awg.s1);
            let mut out = vec![0u8; s1 + wg_pkt.len()];
            if s1 > 0 {
                rng.fill(&mut out[..s1]);
            }
            out[s1..].copy_from_slice(wg_pkt);
            let h = pick_header(awg.h1, awg.h1_max, &mut rng);
            out[s1..s1 + 4].copy_from_slice(&h.to_le_bytes());
            out
        }
        WG_TYPE_RESP => {
            let s2 = usize::from(awg.s2);
            let mut out = vec![0u8; s2 + wg_pkt.len()];
            if s2 > 0 {
                rng.fill(&mut out[..s2]);
            }
            out[s2..].copy_from_slice(wg_pkt);
            let h = pick_header(awg.h2, awg.h2_max, &mut rng);
            out[s2..s2 + 4].copy_from_slice(&h.to_le_bytes());
            out
        }
        WG_TYPE_COOKIE => {
            let s3 = usize::from(awg.s3);
            let mut out = vec![0u8; s3 + wg_pkt.len()];
            if s3 > 0 {
                rng.fill(&mut out[..s3]);
            }
            out[s3..].copy_from_slice(wg_pkt);
            let h = pick_header(awg.h3, awg.h3_max, &mut rng);
            out[s3..s3 + 4].copy_from_slice(&h.to_le_bytes());
            out
        }
        WG_TYPE_DATA => {
            let s4 = usize::from(awg.s4);
            let mut out = vec![0u8; s4 + wg_pkt.len()];
            if s4 > 0 {
                rng.fill(&mut out[..s4]);
            }
            out[s4..].copy_from_slice(wg_pkt);
            let h = pick_header(awg.h4, awg.h4_max, &mut rng);
            out[s4..s4 + 4].copy_from_slice(&h.to_le_bytes());
            out
        }
        _ => wg_pkt.to_vec(),
    }
}

/// Validates and strips AmneziaWG (AWG 1.0 / 2.0 / 3.1) framing back into a standard WireGuard packet.
/// Returns `None` for junk/CPS packets or non-matching noise so callers can safely drop them.
pub fn deobfuscate_wg_packet(raw: &[u8], awg: &AmneziaWgConfig) -> Option<Vec<u8>> {
    deobfuscate_wg_packet_with_hint(raw, awg, false)
}

/// Hint-aware AWG deobfuscation: when `established` is true, checks Data (`H4`/`S4`) before
/// fixed-size control frames so data packets matching control lengths are not misclassified.
pub fn deobfuscate_wg_packet_with_hint(
    raw: &[u8],
    awg: &AmneziaWgConfig,
    established: bool,
) -> Option<Vec<u8>> {
    let s1 = usize::from(awg.s1);
    let s2 = usize::from(awg.s2);
    let s3 = usize::from(awg.s3);
    let s4 = usize::from(awg.s4);
    let check_data = || {
        if raw.len() >= WG_DATA_MIN_LEN + s4
            && read_le_u32(raw, s4).is_some_and(|v| header_matches(v, awg.h4, awg.h4_max))
        {
            let mut out = raw[s4..].to_vec();
            out[0..4].copy_from_slice(&WG_TYPE_DATA.to_le_bytes());
            Some(out)
        } else {
            None
        }
    };
    if established {
        if let Some(data_pkt) = check_data() {
            return Some(data_pkt);
        }
    }
    if raw.len() == WG_INIT_LEN + s1
        && read_le_u32(raw, s1).is_some_and(|v| header_matches(v, awg.h1, awg.h1_max))
    {
        let mut out = raw[s1..].to_vec();
        out[0..4].copy_from_slice(&WG_TYPE_INIT.to_le_bytes());
        Some(out)
    } else if raw.len() == WG_RESP_LEN + s2
        && read_le_u32(raw, s2).is_some_and(|v| header_matches(v, awg.h2, awg.h2_max))
    {
        let mut out = raw[s2..].to_vec();
        out[0..4].copy_from_slice(&WG_TYPE_RESP.to_le_bytes());
        Some(out)
    } else if raw.len() == WG_COOKIE_LEN + s3
        && read_le_u32(raw, s3).is_some_and(|v| header_matches(v, awg.h3, awg.h3_max))
    {
        let mut out = raw[s3..].to_vec();
        out[0..4].copy_from_slice(&WG_TYPE_COOKIE.to_le_bytes());
        Some(out)
    } else {
        check_data()
    }
}

/// Builds the full sequence of UDP datagrams for an outbound WireGuard packet under AmneziaWG 1.0/2.0/3.1.
/// Prepends optional `I1..=I5` CPS signature packets and `Jc` random junk datagrams before Handshake Initiation.
pub fn build_outbound_wire_packets(wg_pkt: &[u8], awg: &AmneziaWgConfig) -> Vec<Vec<u8>> {
    let mut out = Vec::with_capacity(5 + usize::from(awg.jc) + 1);
    if read_le_u32(wg_pkt, 0) == Some(WG_TYPE_INIT) {
        for cps in [
            awg.i1.as_deref(),
            awg.i2.as_deref(),
            awg.i3.as_deref(),
            awg.i4.as_deref(),
            awg.i5.as_deref(),
        ] {
            if let Some(expr) = cps.map(str::trim).filter(|s| !s.is_empty()) {
                if let Ok(pkt) = build_awg_cps_packet(expr) {
                    if !pkt.is_empty() {
                        out.push(pkt);
                    }
                }
            }
        }
    }
    if read_le_u32(wg_pkt, 0) == Some(WG_TYPE_INIT) && awg.jc > 0 && awg.jmax > 0 {
        let mut rng = rand::thread_rng();
        let low = usize::from(awg.jmin.min(awg.jmax));
        let high = usize::from(awg.jmax);
        let s1 = usize::from(awg.s1);
        for _ in 0..awg.jc {
            let len = rng.gen_range(low..=high);
            let mut junk = vec![0u8; len];
            if len > 0 {
                rng.fill(&mut junk[..]);
            }
            if deobfuscate_wg_packet(&junk, awg).is_some() {
                if !junk.is_empty() {
                    junk[0] ^= 0xff;
                }
                if s1 < junk.len() {
                    junk[s1] ^= 0xff;
                }
            }
            out.push(junk);
        }
    }
    out.push(obfuscate_wg_packet(wg_pkt, awg));
    out
}
