use crate::dns::{build_dns_query, extract_dns_answers, resolve_dns_doh_with_desync_fallback};
use crate::error::TransportError;
use crate::socket::{connect_tcp_protected, SharedProtector};
use crate::tls::TlsClientProfile;
use bootfi_model::is_private_or_lan_ip;
use ring::agreement::{EphemeralPrivateKey, X25519};
use ring::rand::SystemRandom;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::task::JoinSet;

pub(super) const DEFAULT_WA_DOH: [([u8; 4], &str, &str); 5] = [
    ([9, 9, 9, 9], "dns.quad9.net", "/dns-query"),
    (
        [94, 140, 14, 140],
        "unfiltered.adguard-dns.com",
        "/dns-query",
    ),
    ([194, 242, 2, 2], "dns.mullvad.net", "/dns-query"),
    ([1, 1, 1, 1], "one.one.one.one", "/dns-query"),
    ([8, 8, 8, 8], "dns.google", "/dns-query"),
];

pub(super) const WA_MMX_SEED_HOSTS: [&str; 4] = [
    "mmx-ds.cdn.whatsapp.net",
    "www.whatsapp.com",
    "web.whatsapp.com",
    "mmg.whatsapp.net",
];

/// Static Meta/WhatsApp VIP pool across multiple `/16` IPv4 prefixes and IPv6 when DoH is blocked.
pub const STATIC_WA_MMX_FALLBACK_IPS: [IpAddr; 6] = [
    IpAddr::V4(Ipv4Addr::new(57, 144, 65, 32)),
    IpAddr::V4(Ipv4Addr::new(57, 144, 245, 32)),
    IpAddr::V4(Ipv4Addr::new(157, 240, 0, 60)),
    IpAddr::V4(Ipv4Addr::new(157, 240, 205, 60)),
    IpAddr::V4(Ipv4Addr::new(31, 13, 72, 52)),
    IpAddr::V6(Ipv6Addr::new(0x2a03, 0x2880, 0xf277, 0x01cd, 0, 0, 0, 1)),
];

pub(super) const MAX_PREFIX_CACHE_ENTRIES: usize = 64;
pub(super) const PREFIX_CACHE_TTL: Duration = Duration::from_secs(300);
pub(super) const POOL_CACHE_TTL: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum WaPrefixKey {
    V4(u32),
    V6([u16; 3]),
}

pub(super) fn wa_prefix_key(ip: IpAddr) -> WaPrefixKey {
    match ip {
        IpAddr::V4(v4) => WaPrefixKey::V4(u32::from(v4) & 0xffff_0000),
        IpAddr::V6(v6) => {
            let s = v6.segments();
            WaPrefixKey::V6([s[0], s[1], s[2]])
        }
    }
}

/// Returns true only for WhatsApp hosts served interchangeably by Meta's `mmx-ds.cdn.whatsapp.net` edge cluster.
pub fn is_whatsapp_mmx_eligible_host(host: &str) -> bool {
    let norm = host.trim().trim_end_matches('.').to_ascii_lowercase();
    matches!(
        norm.as_str(),
        "mmg.whatsapp.net"
            | "www.whatsapp.com"
            | "web.whatsapp.com"
            | "pps.whatsapp.net"
            | "static.whatsapp.net"
            | "mmx-ds.cdn.whatsapp.net"
            | "whatsapp.com"
            | "whatsapp.net"
    )
}

/// Returns true when `host` is a WhatsApp chat signaling host (`e1..e16.whatsapp.net`,
/// `g.whatsapp.net`, or `chat.cdn.whatsapp.net`) that supports Jabber/Noise fallback on port `5222`.
pub fn is_whatsapp_chat_host(host: &str) -> bool {
    let norm = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if norm == "g.whatsapp.net" || norm == "chat.cdn.whatsapp.net" {
        return true;
    }
    if let Some(sub) = norm.strip_suffix(".whatsapp.net") {
        if let Some(num) = sub.strip_prefix('e') {
            return !num.is_empty() && num.bytes().all(|b| b.is_ascii_digit());
        }
    }
    false
}

/// Returns ordered fallback socket addresses for WhatsApp chat hosts, prioritizing port `5222`
/// on `target_ip` (when `current_port != 5222`) followed by alternate-`/16` VIPs on ports `5222`/`443`.
pub fn whatsapp_chat_fallback_addrs(target_ip: IpAddr, current_port: u16) -> Vec<SocketAddr> {
    whatsapp_chat_fallback_addrs_with_family(target_ip, current_port, true)
}

/// Family-filtered variant of [`whatsapp_chat_fallback_addrs`].
pub fn whatsapp_chat_fallback_addrs_with_family(
    target_ip: IpAddr,
    current_port: u16,
    allow_ipv6: bool,
) -> Vec<SocketAddr> {
    let mut addrs = Vec::with_capacity(10);
    if current_port != 5222
        && !is_private_or_lan_ip(target_ip)
        && (allow_ipv6 || target_ip.is_ipv4())
    {
        addrs.push(SocketAddr::new(target_ip, 5222));
    }
    let ordered_ips = prioritize_distinct_prefix_ips(
        STATIC_WA_MMX_FALLBACK_IPS
            .iter()
            .copied()
            .filter(|ip| allow_ipv6 || ip.is_ipv4())
            .collect(),
        &[target_ip],
        STATIC_WA_MMX_FALLBACK_IPS.len(),
    );
    let mut primary_port_ips = Vec::with_capacity(ordered_ips.len());
    let mut v6_primary: Option<IpAddr> = None;
    for ip in ordered_ips {
        if ip.is_ipv6() && v6_primary.is_none() {
            v6_primary = Some(ip);
        } else {
            primary_port_ips.push(ip);
        }
    }
    if let Some(v6) = v6_primary {
        let insert_at = primary_port_ips.len().min(2);
        primary_port_ips.insert(insert_at, v6);
    }
    for ip in &primary_port_ips {
        let port = if current_port == 443 { 5222 } else { 443 };
        let candidate = SocketAddr::new(*ip, port);
        if !addrs.contains(&candidate) {
            addrs.push(candidate);
        }
    }
    for ip in &primary_port_ips {
        let alt_port = if current_port == 443 { 443 } else { 5222 };
        let candidate = SocketAddr::new(*ip, alt_port);
        if !addrs.contains(&candidate) {
            addrs.push(candidate);
        }
    }
    addrs
}

/// Returns true when two IP addresses fall in the same IPv4 `/16` or IPv6 `/48` prefix.
pub fn is_same_whatsapp_blocked_prefix(a: IpAddr, b: IpAddr) -> bool {
    wa_prefix_key(a) == wa_prefix_key(b)
}

/// Filters out private/LAN IPs and prefixes present in `excluded_ips`, prioritizing one IPv4
/// per distinct `/16`, then extra IPv4s, then distinct IPv6 `/48`s, truncated to `max_ips`.
pub fn prioritize_distinct_prefix_ips(
    raw_ips: Vec<IpAddr>,
    excluded_ips: &[IpAddr],
    max_ips: usize,
) -> Vec<IpAddr> {
    let mut v4_unique_prefix = Vec::new();
    let mut v4_extra = Vec::new();
    let mut v6_unique_prefix = Vec::new();
    let mut v6_extra = Vec::new();
    let mut seen_ips = HashSet::new();
    let mut seen_prefixes = HashSet::new();

    for ip in raw_ips {
        if is_private_or_lan_ip(ip) {
            continue;
        }
        if excluded_ips
            .iter()
            .any(|&ex| is_same_whatsapp_blocked_prefix(ip, ex))
        {
            continue;
        }
        if !seen_ips.insert(ip) {
            continue;
        }
        let key = wa_prefix_key(ip);
        if ip.is_ipv4() {
            if seen_prefixes.insert(key) {
                v4_unique_prefix.push(ip);
            } else {
                v4_extra.push(ip);
            }
        } else if seen_prefixes.insert(key) {
            v6_unique_prefix.push(ip);
        } else {
            v6_extra.push(ip);
        }
    }

    let mut ordered = Vec::with_capacity(
        v4_unique_prefix.len() + v4_extra.len() + v6_unique_prefix.len() + v6_extra.len(),
    );
    ordered.extend(v4_unique_prefix);
    ordered.extend(v4_extra);
    ordered.extend(v6_unique_prefix);
    ordered.extend(v6_extra);
    // Keep the IPv4-first VIP preference but never truncate away the only other family.
    if max_ips >= 2 && ordered.len() > max_ips {
        if let Some(i) = ordered.iter().position(IpAddr::is_ipv6) {
            if i >= max_ips {
                ordered[1..=i].rotate_right(1);
            }
        }
    }
    ordered.truncate(max_ips);
    ordered
}

pub(super) async fn resolve_whatsapp_vip_pool(
    doh_endpoints: &[(SocketAddr, &str, &str)],
    timeout: Duration,
    protector: &SharedProtector,
) -> Vec<IpAddr> {
    let doh_list: Vec<(SocketAddr, String, String)> = if doh_endpoints.is_empty() {
        DEFAULT_WA_DOH
            .iter()
            .map(|(octets, host, path)| {
                (
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::from(*octets)), 443),
                    (*host).to_string(),
                    (*path).to_string(),
                )
            })
            .collect()
    } else {
        doh_endpoints
            .iter()
            .take(5)
            .map(|(sa, h, p)| (*sa, (*h).to_string(), (*p).to_string()))
            .collect()
    };

    let per_dns_timeout = timeout.clamp(Duration::from_millis(700), Duration::from_millis(1400));
    let tls = TlsClientProfile::default();
    let mut set = JoinSet::new();

    for (doh_sa, doh_host, doh_path) in &doh_list {
        let doh_sa = *doh_sa;
        for seed in WA_MMX_SEED_HOSTS {
            for qtype in [1u16, 28u16] {
                let tx_id: u16 = rand::random();
                let Ok(query) = build_dns_query(tx_id, seed, qtype) else {
                    continue;
                };
                let doh_host_c = doh_host.clone();
                let doh_path_c = doh_path.clone();
                let tls_c = tls.clone();
                let prot_c = Arc::clone(protector);
                set.spawn(async move {
                    let mut out = Vec::with_capacity(4);
                    if let Ok(resp) = resolve_dns_doh_with_desync_fallback(
                        doh_sa,
                        &doh_host_c,
                        &doh_path_c,
                        &query,
                        &tls_c,
                        per_dns_timeout,
                        prot_c.as_ref(),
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
                    }
                    out
                });
            }
        }
    }

    let overall_budget = timeout.clamp(Duration::from_millis(700), Duration::from_millis(1400));
    let deadline = tokio::time::Instant::now() + overall_budget;
    let mut merged = Vec::with_capacity(16);
    let mut prefixes = HashSet::new();
    while !set.is_empty() {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            set.abort_all();
            break;
        }
        match tokio::time::timeout(rem, set.join_next()).await {
            Ok(Some(Ok(ips))) => {
                for ip in ips {
                    if !merged.contains(&ip) {
                        prefixes.insert(wa_prefix_key(ip));
                        merged.push(ip);
                    }
                }
                if prefixes.len() >= 4 {
                    set.abort_all();
                    break;
                }
            }
            Ok(Some(Err(_))) => continue,
            Ok(None) | Err(_) => {
                set.abort_all();
                break;
            }
        }
    }
    for ip in STATIC_WA_MMX_FALLBACK_IPS {
        if !merged.contains(&ip) {
            merged.push(ip);
        }
    }
    prioritize_distinct_prefix_ips(merged, &[], 12)
}

/// Builds an anonymous 43-byte WhatsApp Noise_XX ClientHello (`WA\x06\x03` + 3-byte length +
/// protobuf `HandshakeMessage.clientHello.ephemeral` X25519 public key) for reachability probing.
pub fn build_whatsapp_noise_client_hello() -> Result<Vec<u8>, TransportError> {
    let rng = SystemRandom::new();
    let priv_key = EphemeralPrivateKey::generate(&X25519, &rng).map_err(|_| {
        TransportError::Protocol("X25519 keygen failed for WhatsApp Noise probe".to_string())
    })?;
    let pub_key = priv_key.compute_public_key().map_err(|_| {
        TransportError::Protocol("X25519 pubkey failed for WhatsApp Noise probe".to_string())
    })?;
    let mut out = Vec::with_capacity(43);
    out.extend_from_slice(b"WA\x06\x03");
    out.extend_from_slice(&[0x00, 0x00, 0x24]); // 36-byte protobuf payload
    out.extend_from_slice(&[0x12, 0x22, 0x0a, 0x20]); // clientHello (field 2), ephemeral (field 1, 32B)
    out.extend_from_slice(pub_key.as_ref());
    Ok(out)
}

/// Validates a WhatsApp Noise ServerHello response buffer (`3-byte len` + protobuf field 3 `0x1a`).
pub fn is_valid_whatsapp_noise_server_hello(buf: &[u8]) -> bool {
    if buf.len() < 4 {
        return false;
    }
    if buf.starts_with(b"HTTP") || buf.starts_with(b"<!DO") || buf.starts_with(b"<htm") {
        return false;
    }
    if buf[0] == 0x15 {
        return false;
    }
    let frame_len = ((buf[0] as usize) << 16) | ((buf[1] as usize) << 8) | (buf[2] as usize);
    if !(36..=16_384).contains(&frame_len) {
        return false;
    }
    buf[3] == 0x1a
}

/// Sends an anonymous WhatsApp Noise_XX ClientHello and verifies a valid ServerHello frame header.
pub async fn verify_whatsapp_noise_over_tcp<S>(
    stream: &mut S,
    timeout: Duration,
) -> Result<(), TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let hello = build_whatsapp_noise_client_hello()?;
    let deadline = tokio::time::Instant::now() + timeout;
    tokio::time::timeout(timeout, stream.write_all(&hello))
        .await
        .map_err(|_| TransportError::Timeout("WhatsApp Noise write timed out".to_string()))??;
    tokio::time::timeout(timeout, stream.flush())
        .await
        .map_err(|_| TransportError::Timeout("WhatsApp Noise flush timed out".to_string()))??;

    let mut hdr = Vec::with_capacity(64);
    let mut tmp = [0u8; 64];
    while hdr.len() < 4 {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            return Err(TransportError::Timeout(
                "Timed out waiting for WhatsApp Noise ServerHello".to_string(),
            ));
        }
        let n = tokio::time::timeout(rem, stream.read(&mut tmp))
            .await
            .map_err(|_| {
                TransportError::Timeout(
                    "Timed out waiting for WhatsApp Noise ServerHello".to_string(),
                )
            })??;
        if n == 0 {
            return Err(TransportError::Protocol(
                "EOF before WhatsApp Noise ServerHello".to_string(),
            ));
        }
        hdr.extend_from_slice(&tmp[..n]);
        if hdr.starts_with(b"HTTP") || hdr.starts_with(b"<!DO") || hdr.starts_with(b"<htm") {
            return Err(TransportError::Protocol(
                "Unexpected HTTP response on WhatsApp Noise port".to_string(),
            ));
        }
        if hdr[0] == 0x15 {
            return Err(TransportError::Protocol(
                "Unexpected TLS alert on WhatsApp Noise port".to_string(),
            ));
        }
    }

    let frame_len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
    if !(36..=16_384).contains(&frame_len) || hdr[3] != 0x1a {
        return Err(TransportError::Protocol(
            "Invalid WhatsApp Noise ServerHello frame".to_string(),
        ));
    }
    let need = (3 + frame_len).min(64);
    while hdr.len() < need {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            return Err(TransportError::Timeout(
                "Truncated WhatsApp Noise ServerHello".to_string(),
            ));
        }
        let n = tokio::time::timeout(rem, stream.read(&mut tmp))
            .await
            .map_err(|_| {
                TransportError::Timeout("Truncated WhatsApp Noise ServerHello".to_string())
            })??;
        if n == 0 {
            return Err(TransportError::Protocol(
                "EOF during WhatsApp Noise ServerHello".to_string(),
            ));
        }
        hdr.extend_from_slice(&tmp[..n]);
    }
    if is_valid_whatsapp_noise_server_hello(&hdr) {
        Ok(())
    } else {
        Err(TransportError::Protocol(
            "Invalid WhatsApp Noise ServerHello payload".to_string(),
        ))
    }
}

/// Discovers a reachable Meta `mmx-ds.cdn.whatsapp.net` VIP avoiding prefixes in `excluded_ips`.
pub async fn discover_reachable_whatsapp_vip_ip(
    excluded_ips: &[IpAddr],
    port: u16,
    doh_endpoints: &[(SocketAddr, &str, &str)],
    timeout: Duration,
    protector: SharedProtector,
) -> Option<IpAddr> {
    let pool = resolve_whatsapp_vip_pool(doh_endpoints, timeout, &protector).await;
    let candidates = prioritize_distinct_prefix_ips(pool, excluded_ips, 6);
    if candidates.is_empty() {
        return None;
    }

    let tcp_timeout = timeout.clamp(Duration::from_millis(700), Duration::from_millis(1600));
    let mut race = JoinSet::new();
    for ip in candidates {
        let prot_c = Arc::clone(&protector);
        race.spawn(async move {
            let res = connect_tcp_protected(
                SocketAddr::new(ip, port),
                tcp_timeout,
                prot_c.as_ref(),
                true,
            )
            .await;
            (ip, res.is_ok())
        });
    }
    while let Some(res) = race.join_next().await {
        if let Ok((ip, true)) = res {
            race.abort_all();
            return Some(ip);
        }
    }
    None
}
