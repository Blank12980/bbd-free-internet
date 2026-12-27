use std::net::IpAddr;

pub(super) fn has_control_chars(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

pub(super) fn has_header_unsafe_chars(s: &str) -> bool {
    s.bytes()
        .any(|b| b.is_ascii_whitespace() || b < 0x20 || b == 0x7f)
}

pub(super) fn is_valid_ipv4_or_cidr(raw: &str) -> bool {
    let t = raw.trim();
    if t.is_empty() || has_header_unsafe_chars(raw) {
        return false;
    }
    t.parse::<std::net::Ipv4Addr>().is_ok() || t.parse::<ipnet::Ipv4Net>().is_ok()
}

pub(super) fn is_valid_ipv6_or_cidr(raw: &str) -> bool {
    let t = raw.trim();
    if t.is_empty() || has_header_unsafe_chars(raw) {
        return false;
    }
    t.parse::<std::net::Ipv6Addr>().is_ok() || t.parse::<ipnet::Ipv6Net>().is_ok()
}

pub(super) fn is_non_canonical_ipv4_or_private_literal(raw_host: &str) -> bool {
    let h = raw_host.trim_end_matches('.').to_ascii_lowercase();
    if h == "localhost" || h.ends_with(".localhost") || h.ends_with(".local") {
        return true;
    }
    // Check shorthand/hex/octal IPv4 notations such as 127.1, 0177.0.0.1, 0x7f000001, 2130706433.
    let mut parts_ok = true;
    let mut octets: Vec<u64> = Vec::new();
    for part in h.split('.') {
        if part.is_empty() {
            parts_ok = false;
            break;
        }
        let parsed = if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X"))
        {
            u64::from_str_radix(hex, 16).ok()
        } else if part.len() > 1
            && part.starts_with('0')
            && part.bytes().all(|b| (b'0'..=b'7').contains(&b))
        {
            u64::from_str_radix(part, 8).ok()
        } else if part.bytes().all(|b| b.is_ascii_digit()) {
            part.parse::<u64>().ok()
        } else {
            None
        };
        match parsed {
            Some(v) => octets.push(v),
            None => {
                parts_ok = false;
                break;
            }
        }
    }
    if parts_ok && !octets.is_empty() && octets.len() <= 4 {
        let ipv4_val: Option<u32> = match octets.as_slice() {
            [a] if *a <= u32::MAX as u64 => Some(*a as u32),
            [a, b] if *a <= 0xff && *b <= 0xff_ffff => Some(((*a as u32) << 24) | (*b as u32)),
            [a, b, c] if *a <= 0xff && *b <= 0xff && *c <= 0xffff => {
                Some(((*a as u32) << 24) | ((*b as u32) << 16) | (*c as u32))
            }
            [a, b, c, d] if *a <= 0xff && *b <= 0xff && *c <= 0xff && *d <= 0xff => {
                Some(((*a as u32) << 24) | ((*b as u32) << 16) | ((*c as u32) << 8) | (*d as u32))
            }
            _ => None,
        };
        if let Some(v) = ipv4_val {
            let ip = IpAddr::V4(std::net::Ipv4Addr::from(v));
            let is_canonical = raw_host == ip.to_string();
            return !is_canonical || crate::net::is_private_or_lan_ip(ip);
        }
        return true;
    }
    false
}

pub(super) fn is_hex_len(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub(super) fn has_overlapping_u32_ranges(ranges: &[(u32, u32)]) -> bool {
    let mut sorted = ranges.to_vec();
    sorted.sort_unstable();
    sorted.windows(2).any(|w| w[1].0 <= w[0].1)
}

pub(super) fn is_valid_awg_cps_expr(expr: &str) -> bool {
    let mut rest = expr.trim();
    if rest.is_empty() || rest.len() > 2048 {
        return false;
    }
    let mut saw_tag = false;
    let mut total_max_len: usize = 0;
    while !rest.is_empty() {
        let Some(after_lt) = rest.strip_prefix('<') else {
            return false;
        };
        let Some(gt) = after_lt.find('>') else {
            return false;
        };
        let tag = after_lt[..gt].trim();
        rest = after_lt[gt + 1..].trim_start();
        saw_tag = true;
        let parts: Vec<&str> = tag.split_whitespace().collect();
        match parts.as_slice() {
            ["t"] | ["c"] => {
                total_max_len = total_max_len.saturating_add(4);
            }
            ["b", hex_raw] => {
                let h = hex_raw
                    .strip_prefix("0x")
                    .or_else(|| hex_raw.strip_prefix("0X"))
                    .unwrap_or(hex_raw);
                if h.is_empty() || h.len() % 2 != 0 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return false;
                }
                total_max_len = total_max_len.saturating_add(h.len() / 2);
            }
            ["r", n_raw] | ["rc", n_raw] | ["rd", n_raw] => {
                let Ok(n) = n_raw.parse::<usize>() else {
                    return false;
                };
                if n == 0 || n > 1400 {
                    return false;
                }
                total_max_len = total_max_len.saturating_add(n);
            }
            _ => return false,
        }
        if total_max_len > 1400 {
            return false;
        }
    }
    saw_tag
}

pub(super) fn is_valid_dns_zone(raw: &str) -> bool {
    let trimmed = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if trimmed.is_empty() || trimmed.len() > 180 || !trimmed.contains('.') {
        return false;
    }
    trimmed.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

pub(super) fn is_valid_host_port(raw: &str) -> bool {
    if has_control_chars(raw) {
        return false;
    }
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.bytes().any(|b| b.is_ascii_whitespace())
        || trimmed.contains('@')
        || trimmed.contains('\\')
    {
        return false;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((ip, tail)) = rest.split_once(']') else {
            return false;
        };
        if ip.parse::<IpAddr>().is_err() {
            return false;
        }
        return tail
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .is_some_and(|p| p > 0);
    }
    let Some((host, port_str)) = trimmed.rsplit_once(':') else {
        return false;
    };
    !host.is_empty()
        && !host.contains(':')
        && (host.contains('.') || host.parse::<IpAddr>().is_ok())
        && port_str.parse::<u16>().is_ok_and(|p| p > 0)
}

pub(super) fn is_public_authority_host(host: &str) -> bool {
    let clean = host.trim().trim_end_matches('.');
    if clean.is_empty() {
        return false;
    }
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return !crate::net::is_private_or_lan_ip(ip);
    }
    !is_non_canonical_ipv4_or_private_literal(clean)
}

pub(super) fn is_valid_public_bootstrap_ip(raw: &str) -> bool {
    !has_header_unsafe_chars(raw)
        && raw
            .trim()
            .parse::<IpAddr>()
            .is_ok_and(|ip| !crate::net::is_private_or_lan_ip(ip))
}

/// Public SSRF-hardened check for `https://` URLs targeting non-private hosts (reused by plugins).
pub fn is_valid_public_https_url(raw: &str) -> bool {
    is_valid_https_url(raw)
}

pub(super) fn is_valid_https_url(raw: &str) -> bool {
    if has_control_chars(raw) {
        return false;
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_whitespace()) {
        return false;
    }
    let Some(idx) = trimmed.find("://") else {
        return false;
    };
    if !trimmed[..idx].eq_ignore_ascii_case("https") {
        return false;
    }
    let authority = trimmed[idx + 3..]
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("");
    if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
        return false;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let Some(end_bracket) = rest.find(']') else {
            return false;
        };
        let ip_part = &rest[..end_bracket];
        if !ip_part
            .parse::<IpAddr>()
            .is_ok_and(|ip| !crate::net::is_private_or_lan_ip(ip))
        {
            return false;
        }
        let port_tail = &rest[end_bracket + 1..];
        if let Some(port_str) = port_tail.strip_prefix(':') {
            return port_str.parse::<u16>().is_ok_and(|p| p > 0);
        }
        return port_tail.is_empty();
    }
    if let Some((host, port_str)) = authority.rsplit_once(':') {
        !host.is_empty()
            && !host.contains(':')
            && (host.contains('.') || host.parse::<IpAddr>().is_ok())
            && is_public_authority_host(host)
            && port_str.parse::<u16>().is_ok_and(|p| p > 0)
    } else {
        !authority.contains(':')
            && (authority.contains('.') || authority.parse::<IpAddr>().is_ok())
            && is_public_authority_host(authority)
    }
}

pub(super) fn is_valid_xdrive_template_url(raw: &str) -> bool {
    let trimmed = raw.trim();
    if !trimmed.contains("{slot}") {
        return false;
    }
    let sample = trimmed
        .replace("{slot}", "0")
        .replace("{dir}", "up")
        .replace("{seq}", "0")
        .replace("{sid}", "0000000000000000");
    if sample.contains('{') || sample.contains('}') {
        return false;
    }
    is_valid_https_url(&sample)
}

pub(super) fn is_valid_water_v1_url(raw: &str) -> bool {
    if has_control_chars(raw) {
        return false;
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || has_header_unsafe_chars(trimmed) {
        return false;
    }
    let Some(idx) = trimmed.find("://") else {
        return false;
    };
    let scheme = trimmed[..idx].to_ascii_lowercase();
    if !matches!(scheme.as_str(), "tcp" | "wss" | "https") {
        return false;
    }
    let authority = trimmed[idx + 3..]
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("");
    if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
        return false;
    }
    let host_part = if let Some(rest) = authority.strip_prefix('[') {
        let Some(end_bracket) = rest.find(']') else {
            return false;
        };
        let ip_part = &rest[..end_bracket];
        let Ok(ip) = ip_part.parse::<IpAddr>() else {
            return false;
        };
        if crate::net::is_private_or_lan_ip(ip) {
            return false;
        }
        let port_tail = &rest[end_bracket + 1..];
        if let Some(port_str) = port_tail.strip_prefix(':') {
            if !port_str.parse::<u16>().is_ok_and(|p| p > 0) {
                return false;
            }
        } else if !port_tail.is_empty() || scheme == "tcp" {
            return false;
        }
        ip_part
    } else if let Some((host, port_str)) = authority.rsplit_once(':') {
        if host.is_empty()
            || host.contains(':')
            || !(host.contains('.') || host.parse::<IpAddr>().is_ok())
            || !port_str.parse::<u16>().is_ok_and(|p| p > 0)
        {
            return false;
        }
        host
    } else {
        if scheme == "tcp"
            || authority.contains(':')
            || !(authority.contains('.') || authority.parse::<IpAddr>().is_ok())
        {
            return false;
        }
        authority
    };
    if let Ok(ip) = host_part.parse::<IpAddr>() {
        if crate::net::is_private_or_lan_ip(ip) {
            return false;
        }
    }
    !is_non_canonical_ipv4_or_private_literal(host_part)
}

pub(super) fn is_valid_wss_relay_url(raw: &str) -> bool {
    if has_control_chars(raw) {
        return false;
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_whitespace()) {
        return false;
    }
    let Some(idx) = trimmed.find("://") else {
        return false;
    };
    let scheme = trimmed[..idx].to_ascii_lowercase();
    if !matches!(scheme.as_str(), "wss" | "https") {
        return false;
    }
    let authority = trimmed[idx + 3..]
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("");
    if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
        return false;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let Some(end_bracket) = rest.find(']') else {
            return false;
        };
        let ip_part = &rest[..end_bracket];
        if !ip_part
            .parse::<IpAddr>()
            .is_ok_and(|ip| !crate::net::is_private_or_lan_ip(ip))
        {
            return false;
        }
        let port_tail = &rest[end_bracket + 1..];
        if let Some(port_str) = port_tail.strip_prefix(':') {
            return port_str.parse::<u16>().is_ok_and(|p| p > 0);
        }
        return port_tail.is_empty();
    }
    if let Some((host, port_str)) = authority.rsplit_once(':') {
        !host.is_empty()
            && !host.contains(':')
            && (host.contains('.') || host.parse::<IpAddr>().is_ok())
            && is_public_authority_host(host)
            && port_str.parse::<u16>().is_ok_and(|p| p > 0)
    } else {
        !authority.contains(':')
            && (authority.contains('.') || authority.parse::<IpAddr>().is_ok())
            && is_public_authority_host(authority)
    }
}

pub(super) fn is_valid_telegram_ws_relay_url(raw: &str) -> bool {
    if has_control_chars(raw) {
        return false;
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_whitespace()) {
        return false;
    }
    let after_scheme = if let Some(idx) = trimmed.find("://") {
        let scheme = &trimmed[..idx];
        if !matches!(scheme.to_ascii_lowercase().as_str(), "wss" | "https") {
            return false;
        }
        &trimmed[idx + 3..]
    } else {
        trimmed
    };
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
        return false;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let Some(end_bracket) = rest.find(']') else {
            return false;
        };
        let ip_part = &rest[..end_bracket];
        if !ip_part
            .parse::<IpAddr>()
            .is_ok_and(|ip| !crate::net::is_private_or_lan_ip(ip))
        {
            return false;
        }
        let port_tail = &rest[end_bracket + 1..];
        if let Some(port_str) = port_tail.strip_prefix(':') {
            return port_str.parse::<u16>().is_ok_and(|p| p > 0);
        }
        return port_tail.is_empty();
    }
    if let Some((host, port_str)) = authority.rsplit_once(':') {
        !host.is_empty()
            && !host.contains(':')
            && (host.contains('.') || host.parse::<IpAddr>().is_ok())
            && is_public_authority_host(host)
            && port_str.parse::<u16>().is_ok_and(|p| p > 0)
    } else {
        !authority.contains(':')
            && (authority.contains('.') || authority.parse::<IpAddr>().is_ok())
            && is_public_authority_host(authority)
    }
}

pub(super) fn is_valid_cf_proxy_domain(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 253
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_whitespace() || !(0x20..=0x7e).contains(&b))
        || trimmed.contains("://")
        || trimmed.contains('/')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.contains(':')
        || trimmed.contains('@')
    {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.parse::<IpAddr>().is_ok()
        || lower == "web.telegram.org"
        || lower.ends_with(".web.telegram.org")
    {
        return false;
    }
    let labels: Vec<&str> = lower.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    labels.iter().all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}
