use bootfi_model::TcpDesyncMode;
use std::collections::BTreeMap;

use super::tls_split::find_tls_sni_bounds;

pub(super) const MAX_HELLO_PREFIX: usize = 32 * 1024;

pub(super) enum HelloExtent {
    Partial,
    Complete { wire_len: usize, body_len: usize },
    Invalid,
}

// A single bounded walk covers split record headers and split handshake headers.
// Accumulate only the four length/type bytes until all records are present.
pub(super) fn hello_extent(input: &[u8]) -> HelloExtent {
    let mut header = [0; 4];
    let mut count = 0;
    let mut offset = 0;
    for _ in 0..16 {
        let data = &input[offset..];
        if data.len() < 5 {
            return if data.is_empty() || data[0] == 22 {
                HelloExtent::Partial
            } else {
                HelloExtent::Invalid
            };
        }
        let Some(end) = tls_client_hello_expected_len(data) else {
            return HelloExtent::Invalid;
        };
        offset += end;
        if offset > MAX_HELLO_PREFIX {
            return HelloExtent::Invalid;
        }
        let Some(record) = data.get(5..end) else {
            return HelloExtent::Partial;
        };
        if count < 4 {
            let n = record.len().min(4 - count);
            header[count..count + n].copy_from_slice(&record[..n]);
        }
        count += record.len();
        if header[0] != 1 {
            return HelloExtent::Invalid;
        }
        if count >= 4 {
            let wanted = 4 + u32::from_be_bytes([0, header[1], header[2], header[3]]) as usize;
            if !(42..=MAX_HELLO_PREFIX).contains(&wanted) || count > wanted {
                return HelloExtent::Invalid;
            }
            if wanted == count {
                return HelloExtent::Complete {
                    wire_len: offset,
                    body_len: count,
                };
            }
        }
    }
    HelloExtent::Invalid
}

pub fn client_hello_incomplete(input: &[u8]) -> bool {
    !input.is_empty() && matches!(hello_extent(input), HelloExtent::Partial)
}

/// Do not retry a prefix containing an HTTP request or a TLS early data record.
pub fn standalone_client_hello(input: &[u8]) -> bool {
    matches!(hello_extent(input),HelloExtent::Complete{wire_len,..} if wire_len==input.len())
}

/// Extract the name from a complete handshake. Keep the common single-record path allocation-free
/// until the name is known. Neither path alters the original wire representation.
pub fn extract_tls_sni_host(payload: &[u8]) -> Option<String> {
    let HelloExtent::Complete { wire_len, body_len } = hello_extent(payload) else {
        return None;
    };
    let mut joined = Vec::new();
    let hello = if wire_len == body_len + 5 {
        &payload[5..wire_len]
    } else {
        let mut data = &payload[..wire_len];
        joined.reserve(body_len);
        while !data.is_empty() {
            let end = tls_client_hello_expected_len(data)?;
            joined.extend_from_slice(data.get(5..end)?);
            data = &data[end..];
        }
        &joined
    };
    let (start, _, end) = find_tls_sni_bounds(hello)?;
    let name = std::str::from_utf8(hello.get(start..end)?).ok()?;
    rustls_pki_types::DnsName::try_from(name).ok()?;
    let norm = name.trim_end_matches('.').to_ascii_lowercase();
    (!norm.is_empty()).then_some(norm)
}

pub(super) fn matches_domain_suffix(host_lower: &str, suffix: &str) -> bool {
    host_lower == suffix
        || (host_lower.len() > suffix.len()
            && host_lower.ends_with(suffix)
            && host_lower.as_bytes()[host_lower.len() - suffix.len() - 1] == b'.')
}

/// Maps an SNI hostname into BootFI's built-in service hostlist category.
pub fn classify_sni_category(sni: &str) -> &'static str {
    let lower = sni.trim().trim_end_matches('.').to_ascii_lowercase();
    const YOUTUBE_DOMAINS: &[&str] = &[
        "youtube.com",
        "youtu.be",
        "ytimg.com",
        "googlevideo.com",
        "ggpht.com",
        "youtubei.googleapis.com",
        "jnn-pa.googleapis.com",
    ];
    const DISCORD_DOMAINS: &[&str] = &[
        "discord.com",
        "discord.gg",
        "discordapp.com",
        "discordapp.net",
        "discord.media",
        "discordcdn.com",
    ];
    const TELEGRAM_DOMAINS: &[&str] = &["telegram.org", "t.me", "tdesktop.com", "telegra.ph"];
    const WHATSAPP_DOMAINS: &[&str] = &["whatsapp.com", "whatsapp.net", "wa.me"];

    if YOUTUBE_DOMAINS
        .iter()
        .any(|d| matches_domain_suffix(&lower, d))
    {
        "youtube"
    } else if DISCORD_DOMAINS
        .iter()
        .any(|d| matches_domain_suffix(&lower, d))
    {
        "discord"
    } else if TELEGRAM_DOMAINS
        .iter()
        .any(|d| matches_domain_suffix(&lower, d))
    {
        "telegram"
    } else if WHATSAPP_DOMAINS
        .iter()
        .any(|d| matches_domain_suffix(&lower, d))
    {
        "whatsapp"
    } else {
        "other"
    }
}

/// Resolves an explicit per-domain, domain-suffix, or service-category `TcpDesyncMode` override.
pub fn resolve_sni_override_mode(
    sni: Option<&str>,
    map: &BTreeMap<String, TcpDesyncMode>,
) -> Option<TcpDesyncMode> {
    if map.is_empty() {
        return None;
    }
    let host = sni?.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    if let Some(&mode) = map.get(&host) {
        return Some(mode);
    }
    let mut best_suffix: Option<(usize, TcpDesyncMode)> = None;
    for (pat, &mode) in map {
        let mut pat_lower = pat.trim().trim_end_matches('.').to_ascii_lowercase();
        if let Some(stripped) = pat_lower.strip_prefix("*.") {
            pat_lower = stripped.to_string();
        }
        if pat_lower == host {
            return Some(mode);
        }
        if pat_lower.contains('.')
            && matches_domain_suffix(&host, &pat_lower)
            && best_suffix.is_none_or(|(len, _)| pat_lower.len() > len)
        {
            best_suffix = Some((pat_lower.len(), mode));
        }
    }
    if let Some((_, mode)) = best_suffix {
        return Some(mode);
    }
    let cat = classify_sni_category(&host);
    map.get(cat).copied()
}

/// Returns total wire byte length of a leading TLS record (`5 + rec_len`) when `prefix` starts
/// with a TLS ClientHello-compatible handshake header, up to RFC 8446 16 KiB record bounds.
pub fn tls_client_hello_expected_len(prefix: &[u8]) -> Option<usize> {
    if prefix.len() < 5 || prefix[0] != 0x16 || prefix[1] != 0x03 {
        return None;
    }
    let rec_len = u16::from_be_bytes([prefix[3], prefix[4]]) as usize;
    if (1..=16_384).contains(&rec_len) {
        Some(5 + rec_len)
    } else {
        None
    }
}

/// Splits a plain HTTP request across the `Host:` header value, optionally applying `hOsT` case-mix.
pub fn split_http_host_request(data: &[u8], mix_case: bool) -> Option<(Vec<u8>, Vec<u8>)> {
    const METHODS: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"DELETE ",
        b"OPTIONS ",
        b"PATCH ",
        b"CONNECT ",
    ];
    if !METHODS.iter().any(|m| data.starts_with(m)) {
        return None;
    }
    let hdr_end = data
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(data.len());

    let mut pos = data[..hdr_end].windows(2).position(|w| w == b"\r\n")? + 2;
    while pos + 5 <= hdr_end {
        let next_crlf = data[pos..hdr_end]
            .windows(2)
            .position(|w| w == b"\r\n")
            .map(|rel| pos + rel)
            .unwrap_or(hdr_end);
        if data[pos..next_crlf].len() >= 5 && data[pos..pos + 5].eq_ignore_ascii_case(b"host:") {
            let mut val_start = pos + 5;
            while val_start < next_crlf && (data[val_start] == b' ' || data[val_start] == b'\t') {
                val_start += 1;
            }
            if next_crlf > val_start + 3 {
                let mut rewritten = data.to_vec();
                if mix_case {
                    rewritten[pos..pos + 4].copy_from_slice(b"hOsT");
                }
                let cut = val_start + (next_crlf - val_start) / 2;
                let first = rewritten[..cut].to_vec();
                let second = rewritten[cut..].to_vec();
                return Some((first, second));
            }
        }
        if next_crlf >= hdr_end {
            break;
        }
        pos = next_crlf + 2;
    }
    None
}

/// Returns true if an outbound UDP datagram on port 443 resembles a QUIC handshake/Initial or Short Header packet.
pub fn is_quic_443_datagram(dst_port: u16, payload: &[u8]) -> bool {
    dst_port == 443 && payload.len() >= 20 && ((payload[0] & 0xc0) != 0 || payload.len() >= 1200)
}

/// Returns true when `payload` starts with a WhatsApp Noise_XX handshake header
/// (`WA<major><minor>` with binary major/minor version, or `ED\x00<1..=4>` edge routing header).
/// These binary frames must never be split with DPI desync, OOB urgent bytes, or low TTL.
pub fn is_whatsapp_noise_handshake(payload: &[u8]) -> bool {
    if payload.len() >= 4 {
        if payload[0] == b'W'
            && payload[1] == b'A'
            && (2..=12).contains(&payload[2])
            && payload[3] <= 12
        {
            return true;
        }
        if payload[0] == b'E'
            && payload[1] == b'D'
            && payload[2] == 0x00
            && (1..=4).contains(&payload[3])
        {
            return true;
        }
    }
    false
}

/// Returns true for short partial prefixes of a WhatsApp `WA`/`ED` handshake as well as
/// complete headers matching [`is_whatsapp_noise_handshake`].
pub fn is_whatsapp_noise_prefix(payload: &[u8]) -> bool {
    match payload {
        b"W" | b"WA" | b"E" | b"ED" | b"ED\x00" => true,
        [b'W', b'A', ver] => (2..=12).contains(ver),
        _ => is_whatsapp_noise_handshake(payload),
    }
}

/// Parses the expected total byte length of a WhatsApp Noise_XX ClientHello frame
/// (optional `ED\x00<1..=4>` edge routing block followed by `WA<major><minor>` + 3-byte length).
pub fn whatsapp_noise_handshake_expected_len(payload: &[u8]) -> Option<usize> {
    let mut offset = 0usize;
    if payload.len() >= 4
        && payload[0] == b'E'
        && payload[1] == b'D'
        && payload[2] == 0x00
        && (1..=4).contains(&payload[3])
    {
        if payload.len() < 7 {
            return None;
        }
        let edge_len =
            ((payload[4] as usize) << 16) | ((payload[5] as usize) << 8) | (payload[6] as usize);
        if edge_len > 4096 {
            return None;
        }
        offset = 7 + edge_len;
    }

    if payload.len() < offset + 7 {
        return None;
    }
    if payload[offset] != b'W'
        || payload[offset + 1] != b'A'
        || !(2..=12).contains(&payload[offset + 2])
        || payload[offset + 3] > 12
    {
        return None;
    }
    let hs_len = ((payload[offset + 4] as usize) << 16)
        | ((payload[offset + 5] as usize) << 8)
        | (payload[offset + 6] as usize);
    if !(1..=16_384).contains(&hs_len) {
        return None;
    }
    let total = offset.checked_add(7)?.checked_add(hs_len)?;
    (total <= 20_480).then_some(total)
}

/// Returns true while `payload` looks like an incomplete WhatsApp Noise_XX ClientHello
/// (partial `ED`/`WA` header or body shorter than the declared frame length).
pub fn whatsapp_noise_handshake_incomplete(payload: &[u8]) -> bool {
    if !is_whatsapp_noise_prefix(payload) {
        return false;
    }
    if let Some(expected) = whatsapp_noise_handshake_expected_len(payload) {
        return payload.len() < expected;
    }
    if payload.len() >= 4
        && payload[0] == b'E'
        && payload[1] == b'D'
        && payload[2] == 0x00
        && (1..=4).contains(&payload[3])
    {
        if payload.len() >= 7 {
            let edge_len = ((payload[4] as usize) << 16)
                | ((payload[5] as usize) << 8)
                | (payload[6] as usize);
            if edge_len > 4096 {
                return false;
            }
            let wa_off = 7 + edge_len;
            if payload.len() >= wa_off + 7 {
                // Length was present but invalid / out of range.
                return false;
            }
            if payload.len() >= wa_off + 4 {
                if payload[wa_off] != b'W'
                    || payload[wa_off + 1] != b'A'
                    || !(2..=12).contains(&payload[wa_off + 2])
                    || payload[wa_off + 3] > 12
                {
                    return false;
                }
            } else if payload.len() > wa_off {
                let tail = &payload[wa_off..];
                if tail[0] != b'W'
                    || (tail.len() >= 2 && tail[1] != b'A')
                    || (tail.len() >= 3 && !(2..=12).contains(&tail[2]))
                {
                    return false;
                }
            }
        }
        return payload.len() < 4103;
    }
    if payload.len() >= 7 && payload[0] == b'W' && payload[1] == b'A' {
        return false;
    }
    payload.len() < 4103
}

/// Returns true for standard OS/OEM captive-portal & connectivity-check hostnames
/// that should bypass DPI mutation so validation probes stay fast and unmodified.
pub fn is_os_connectivity_check_host(host: &str) -> bool {
    let norm = host.trim().trim_end_matches('.').to_ascii_lowercase();
    matches!(
        norm.as_str(),
        "connectivitycheck.gstatic.com"
            | "connectivitycheck.android.com"
            | "clients1.google.com"
            | "clients3.google.com"
            | "connect.rom.miui.com"
            | "connectivitycheck.platform.hicloud.com"
            | "connectivitycheck.cbg-app.huawei.com"
            | "wifi.vivo.com.cn"
            | "captive.apple.com"
            | "www.msftconnecttest.com"
            | "www.msftncsi.com"
            | "dns.msftncsi.com"
            | "detectportal.firefox.com"
            | "nmcheck.gnome.org"
            | "networkcheck.kde.org"
    )
}

/// Returns true when `payload` starts with a plain HTTP `GET`/`HEAD` connectivity probe path.
pub fn is_connectivity_204_http_request(payload: &[u8]) -> bool {
    let cap = payload.len().min(256);
    let head = &payload[..cap];
    let line_end = head.windows(2).position(|w| w == b"\r\n").unwrap_or(cap);
    let Ok(line) = std::str::from_utf8(&head[..line_end]) else {
        return false;
    };
    let rest = if let Some(r) = line.strip_prefix("GET ") {
        r
    } else if let Some(r) = line.strip_prefix("HEAD ") {
        r
    } else {
        return false;
    };
    let Some((target, _)) = rest.split_once(' ') else {
        return false;
    };
    const PROBE_PATHS: [&str; 6] = [
        "/generate_204",
        "/gen_204",
        "/hotspot-detect.html",
        "/connecttest.txt",
        "/ncsi.txt",
        "/canonical.html",
    ];
    PROBE_PATHS.iter().any(|&p| {
        target == p
            || target
                .strip_prefix(p)
                .is_some_and(|suffix| suffix.starts_with('?'))
    })
}

/// Returns true when `payload` is a STUN Binding Request (WhatsApp/WebRTC/Discord ICE)
/// or Discord Voice IP Discovery packet, excluding live RTP voice media frames.
pub fn is_voice_discovery_udp(payload: &[u8]) -> bool {
    let is_stun_binding = payload.len() >= 20
        && payload[0] == 0x00
        && payload[1] == 0x01
        && payload[4..8] == [0x21, 0x12, 0xa4, 0x42];
    let is_discord_ip_discovery = payload.len() == 74 && payload[0..4] == [0x00, 0x01, 0x00, 0x46];
    is_stun_binding || is_discord_ip_discovery
}
