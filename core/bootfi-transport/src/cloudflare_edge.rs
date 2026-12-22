//! Cloudflare Anycast clean-edge IP pool and alternative HTTP/HTTPS port discovery.
//!
//! When an ISP or mobile carrier L3-drops a DNS-resolved Cloudflare IP (or blocks port 443
//! to common Anycast ranges), other Cloudflare Anycast `/16` blocks and official Cloudflare
//! proxy ports (`80`, `8080`, `8880`, `2052`, `2082`, `2086`, `2095` for HTTP/WS and `443`,
//! `8443`, `2053`, `2083`, `2087`, `2096` for HTTPS/WSS) often remain reachable and route to
//! the exact same Cloudflare-proxied origin with the target `Host`/SNI intact.

use crate::socket::{connect_tcp_protected, SharedProtector, SocketProtector};
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tokio::task::JoinSet;

/// Official Cloudflare Anycast proxy HTTP/WS ports (cfws80 family).
pub const CLOUDFLARE_ALT_HTTP_PORTS: [u16; 7] = [80, 8080, 8880, 2052, 2082, 2086, 2095];

/// Official Cloudflare Anycast proxy HTTPS/WSS ports.
pub const CLOUDFLARE_ALT_HTTPS_PORTS: [u16; 6] = [443, 8443, 2053, 2083, 2087, 2096];

const CACHE_TTL: Duration = Duration::from_secs(900);
const MAX_CACHED_HITS: usize = 16;

/// Diverse AS13335 Cloudflare Anycast edge IPs interleaved across distinct allocation blocks
/// (`104.16/12`, `172.64/13`, `162.158/15`, `188.114.96/20`, `198.41.128/17`, `141.101.64/18`) and IPv6.
/// Public DNS resolver IPs (`1.1.1.1`, `1.0.0.1`) are excluded because they serve `cloudflare-dns.com` certs.
pub const CLOUDFLARE_EDGE_POOL: [IpAddr; 30] = [
    IpAddr::V4(Ipv4Addr::new(104, 16, 0, 1)),
    IpAddr::V4(Ipv4Addr::new(172, 64, 0, 1)),
    IpAddr::V4(Ipv4Addr::new(162, 159, 135, 42)),
    IpAddr::V4(Ipv4Addr::new(188, 114, 96, 3)),
    IpAddr::V4(Ipv4Addr::new(198, 41, 192, 47)),
    IpAddr::V4(Ipv4Addr::new(141, 101, 64, 1)),
    IpAddr::V4(Ipv4Addr::new(104, 18, 0, 1)),
    IpAddr::V4(Ipv4Addr::new(172, 67, 0, 1)),
    IpAddr::V4(Ipv4Addr::new(162, 159, 136, 42)),
    IpAddr::V4(Ipv4Addr::new(188, 114, 97, 3)),
    IpAddr::V4(Ipv4Addr::new(198, 41, 200, 47)),
    IpAddr::V4(Ipv4Addr::new(104, 21, 0, 1)),
    IpAddr::V4(Ipv4Addr::new(172, 65, 0, 1)),
    IpAddr::V4(Ipv4Addr::new(162, 159, 137, 42)),
    IpAddr::V4(Ipv4Addr::new(188, 114, 98, 3)),
    IpAddr::V4(Ipv4Addr::new(104, 24, 0, 1)),
    IpAddr::V4(Ipv4Addr::new(172, 66, 0, 1)),
    IpAddr::V4(Ipv4Addr::new(162, 159, 138, 42)),
    IpAddr::V4(Ipv4Addr::new(188, 114, 99, 3)),
    IpAddr::V4(Ipv4Addr::new(104, 17, 0, 1)),
    IpAddr::V4(Ipv4Addr::new(104, 19, 0, 1)),
    IpAddr::V4(Ipv4Addr::new(104, 20, 0, 1)),
    IpAddr::V4(Ipv4Addr::new(104, 22, 0, 1)),
    IpAddr::V4(Ipv4Addr::new(104, 25, 0, 1)),
    IpAddr::V4(Ipv4Addr::new(104, 26, 0, 1)),
    IpAddr::V4(Ipv4Addr::new(104, 27, 0, 1)),
    IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0x6810, 1)),
    IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0x6812, 1)),
    IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0xac43, 1)),
    IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x10, 0, 0, 0, 0xac43, 1)),
];

/// Returns `true` if `ip` lies inside known public Cloudflare Anycast (AS13335) prefixes.
pub fn is_cloudflare_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            (a == 104 && (16..=31).contains(&b))
                || (a == 172 && (64..=71).contains(&b))
                || (a == 162 && (b == 158 || b == 159))
                || (a == 188 && b == 114 && (96..=111).contains(&c))
                || (a == 198 && b == 41 && c >= 128)
                || (a == 141 && b == 101 && (64..=127).contains(&c))
                || (a == 108 && b == 162 && c >= 192)
                || (a == 190 && b == 93 && (240..=255).contains(&c))
                || (a == 197 && b == 234 && (240..=243).contains(&c))
                || (a == 103 && b == 21 && (244..=247).contains(&c))
                || (a == 103 && b == 22 && (200..=203).contains(&c))
                || (a == 103 && b == 31 && (4..=7).contains(&c))
                || (a == 131 && b == 0 && (72..=75).contains(&c))
                || (a == 1 && b == 0 && c == 0)
                || (a == 1 && b == 1 && c == 1)
        }
        IpAddr::V6(v6) => {
            let [s0, s1, ..] = v6.segments();
            (s0 == 0x2606 && s1 == 0x4700)
                || (s0 == 0x2803 && s1 == 0xf800)
                || (s0 == 0x2400 && s1 == 0xcb00)
                || (s0 == 0x2405 && (s1 == 0xb500 || s1 == 0x8100))
                || (s0 == 0x2a06 && (0x98c0..=0x98c7).contains(&s1))
                || (s0 == 0x2c0f && s1 == 0xf248)
        }
    }
}

/// Returns `true` if `host` belongs to Cloudflare-fronted Discord web/API/gateway/CDN domains
/// that accept clean-edge Anycast IP and alternative HTTPS port substitution.
pub fn is_cloudflare_discord_eligible_host(host: &str) -> bool {
    let lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    matches!(
        lower.as_str(),
        "discord.com"
            | "www.discord.com"
            | "gateway.discord.gg"
            | "cdn.discordapp.com"
            | "media.discordapp.net"
            | "router.discordapp.net"
            | "status.discord.com"
    ) || lower.ends_with(".discord.com")
        || lower.ends_with(".discord.gg")
        || lower.ends_with(".discordapp.com")
        || lower.ends_with(".discordapp.net")
}

/// Returns `true` when both IPs belong to the same `/16` (IPv4) or `/48` (IPv6) prefix.
pub fn is_same_cf_prefix(a: IpAddr, b: IpAddr) -> bool {
    match (a, b) {
        (IpAddr::V4(va), IpAddr::V4(vb)) => {
            let ao = va.octets();
            let bo = vb.octets();
            ao[0] == bo[0] && ao[1] == bo[1]
        }
        (IpAddr::V6(va), IpAddr::V6(vb)) => {
            let asg = va.segments();
            let bsg = vb.segments();
            asg[0] == bsg[0] && asg[1] == bsg[1] && asg[2] == bsg[2]
        }
        _ => false,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum PrefixKey {
    V4([u8; 2]),
    V6([u16; 3]),
}

fn prefix_key(ip: IpAddr) -> PrefixKey {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            PrefixKey::V4([o[0], o[1]])
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            PrefixKey::V6([s[0], s[1], s[2]])
        }
    }
}

/// Deduplicates and prioritizes Cloudflare edge IPs across diverse `/16` (and IPv6 `/48`) prefixes
/// while excluding `blocked_ip` and reserving room for IPv6 entries when present.
pub fn prioritize_cf_edge_candidates(
    raw_ips: impl IntoIterator<Item = IpAddr>,
    blocked_ip: Option<IpAddr>,
    max_ips: usize,
) -> Vec<IpAddr> {
    if max_ips == 0 {
        return Vec::new();
    }

    let mut seen_ips = HashSet::new();
    let mut diff_prefix = Vec::new();
    let mut same_prefix = Vec::new();

    for ip in raw_ips {
        if blocked_ip == Some(ip) || !seen_ips.insert(ip) {
            continue;
        }
        if blocked_ip.is_some_and(|blocked| is_same_cf_prefix(ip, blocked)) {
            same_prefix.push(ip);
        } else {
            diff_prefix.push(ip);
        }
    }

    let mut ordered_v4 = Vec::new();
    let mut ordered_v6 = Vec::new();
    let mut seen_prefixes = HashSet::new();

    // First pass: one representative per distinct prefix in different-prefix bucket.
    let mut remainder_diff = Vec::new();
    for ip in diff_prefix {
        if seen_prefixes.insert(prefix_key(ip)) {
            if ip.is_ipv6() {
                ordered_v6.push(ip);
            } else {
                ordered_v4.push(ip);
            }
        } else {
            remainder_diff.push(ip);
        }
    }

    for ip in remainder_diff.into_iter().chain(same_prefix) {
        if ip.is_ipv6() {
            ordered_v6.push(ip);
        } else {
            ordered_v4.push(ip);
        }
    }

    let v6_quota = if ordered_v6.is_empty() {
        0
    } else if ordered_v4.is_empty() {
        max_ips
    } else {
        (max_ips / 4).clamp(1, 3).min(ordered_v6.len())
    };
    let v4_quota = max_ips.saturating_sub(v6_quota);

    let mut result: Vec<IpAddr> = ordered_v4.iter().copied().take(v4_quota).collect();
    result.extend(ordered_v6.iter().copied().take(v6_quota));

    if result.len() < max_ips {
        for ip in ordered_v4
            .into_iter()
            .skip(v4_quota)
            .chain(ordered_v6.into_iter().skip(v6_quota))
        {
            if result.len() >= max_ips {
                break;
            }
            if !result.contains(&ip) {
                result.push(ip);
            }
        }
    }

    result
}

fn build_probe_targets(blocked_ip: Option<IpAddr>, ports: &[u16]) -> Vec<SocketAddr> {
    let probe_ports: Vec<u16> = if ports.is_empty() {
        vec![443]
    } else {
        ports.iter().copied().take(6).collect()
    };
    let ips = prioritize_cf_edge_candidates(CLOUDFLARE_EDGE_POOL, blocked_ip, 14);
    let mut targets = Vec::new();

    // Interleave (ip, port) pairs across all candidate ports so truncated callers
    // probe diverse AS13335 blocks AND alt ports early without stalling on one port.
    let max_rounds = ips.len();
    for round in 0..max_rounds {
        for (p_idx, &port) in probe_ports.iter().enumerate() {
            if p_idx > 0 && round >= 6 {
                continue;
            }
            if let Some(&ip) = ips.get(round) {
                let sa = SocketAddr::new(ip, port);
                if !targets.contains(&sa) {
                    targets.push(sa);
                }
            }
        }
    }
    targets
}

/// Discovers reachable `(edge_ip, port)` endpoints from `CLOUDFLARE_EDGE_POOL` using `JoinSet`.
pub async fn discover_reachable_cloudflare_edge(
    blocked_ip: Option<IpAddr>,
    ports: &[u16],
    timeout: Duration,
    protector: SharedProtector,
) -> Vec<SocketAddr> {
    let targets = build_probe_targets(blocked_ip, ports);
    if targets.is_empty() {
        return Vec::new();
    }

    let mut set = JoinSet::new();
    for addr in targets.into_iter().take(24) {
        let prot = protector.clone();
        set.spawn(async move {
            let start = Instant::now();
            match connect_tcp_protected(addr, timeout, prot.as_ref(), true).await {
                Ok(_stream) => Some((addr, start.elapsed())),
                Err(_) => None,
            }
        });
    }

    let mut hits: Vec<(SocketAddr, Duration)> = Vec::new();
    while let Some(joined) = set.join_next().await {
        if let Ok(Some(hit)) = joined {
            hits.push(hit);
            if hits.len() >= 6 {
                break;
            }
        }
    }
    set.abort_all();

    hits.sort_by_key(|(_, rtt)| *rtt);
    hits.into_iter().map(|(addr, _)| addr).collect()
}

async fn probe_single_addr_ref(
    addr: SocketAddr,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Option<(SocketAddr, Duration)> {
    let start = Instant::now();
    match connect_tcp_protected(addr, timeout, protector, true).await {
        Ok(_stream) => Some((addr, start.elapsed())),
        Err(_) => None,
    }
}

/// Non-`'static` variant of [`discover_reachable_cloudflare_edge`] taking `&dyn SocketProtector`.
pub async fn discover_reachable_cloudflare_edge_with_ref(
    blocked_ip: Option<IpAddr>,
    ports: &[u16],
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Vec<SocketAddr> {
    let targets = build_probe_targets(blocked_ip, ports);
    if targets.is_empty() {
        return Vec::new();
    }

    let mut hits: Vec<(SocketAddr, Duration)> = Vec::new();
    for chunk in targets.chunks(2).take(10) {
        let f0 = async {
            if let Some(&addr) = chunk.first() {
                probe_single_addr_ref(addr, timeout, protector).await
            } else {
                None
            }
        };
        let f1 = async {
            if let Some(&addr) = chunk.get(1) {
                probe_single_addr_ref(addr, timeout, protector).await
            } else {
                None
            }
        };

        let (r0, r1) = tokio::join!(f0, f1);
        for res in [r0, r1].into_iter().flatten() {
            hits.push(res);
        }
        if hits.len() >= 4 {
            break;
        }
    }

    hits.sort_by_key(|(_, rtt)| *rtt);
    hits.into_iter().map(|(addr, _)| addr).collect()
}

/// Process-local runtime cache of working Cloudflare Anycast clean-edge endpoints.
#[derive(Debug, Default)]
struct CfCacheInner {
    net_gen: u64,
    entries: Vec<(Option<IpAddr>, SocketAddr, Instant)>,
}

/// Process-local runtime cache of working Cloudflare Anycast clean-edge endpoints.
#[derive(Debug, Default)]
pub struct CloudflareEdgeFallbackCache {
    inner: Mutex<CfCacheInner>,
}

impl CloudflareEdgeFallbackCache {
    /// Creates an empty fallback cache.
    pub fn new() -> Self {
        Self::default()
    }

    /// Clears all cached clean-edge endpoints (e.g. on network change).
    pub fn clear(&self) {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        inner.entries.clear();
    }

    /// Advances the cache generation monotonically and clears stale entries if `net_gen` increased.
    /// Returns `false` for stale callers (`net_gen < inner.net_gen`) so they cannot roll back cache state.
    pub fn reset_if_stale_gen(&self, net_gen: u64) -> bool {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if net_gen < inner.net_gen {
            return false;
        }
        if net_gen > inner.net_gen {
            inner.net_gen = net_gen;
            inner.entries.clear();
        }
        true
    }

    /// Returns cached clean-edge candidates for `blocked_ip`, filtering expired and blocked entries.
    pub fn cached_for_blocked(&self, blocked_ip: Option<IpAddr>) -> Vec<SocketAddr> {
        self.cached_for_blocked_filtered(blocked_ip, &[], true)
    }

    /// Returns cached clean-edge candidates filtered by allowed `ports` (if non-empty) and `allow_ipv6`.
    pub fn cached_for_blocked_filtered(
        &self,
        blocked_ip: Option<IpAddr>,
        ports: &[u16],
        allow_ipv6: bool,
    ) -> Vec<SocketAddr> {
        let now = Instant::now();
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        inner
            .entries
            .retain(|(_, _, ts)| now.duration_since(*ts) < CACHE_TTL);

        let allowed = |edge: &SocketAddr| {
            (allow_ipv6 || edge.is_ipv4()) && (ports.is_empty() || ports.contains(&edge.port()))
        };

        let mut out = Vec::new();
        // Exact match for `blocked_ip` first.
        if let Some(blocked) = blocked_ip {
            for (tag, edge, _) in inner.entries.iter() {
                if *tag == Some(blocked) && allowed(edge) && !out.contains(edge) {
                    out.push(*edge);
                }
            }
        }
        // Remaining learned edges excluding `blocked_ip` itself.
        for (_, edge, _) in inner.entries.iter() {
            if blocked_ip != Some(edge.ip()) && allowed(edge) && !out.contains(edge) {
                out.push(*edge);
            }
        }
        out
    }

    /// Records a working Cloudflare clean-edge socket address.
    pub fn record_success(&self, blocked_ip: Option<IpAddr>, edge: SocketAddr) {
        let now = Instant::now();
        let tag = blocked_ip.filter(|&b| b != edge.ip());
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        inner.entries.retain(|(existing_tag, existing_edge, ts)| {
            !(existing_tag == &tag && existing_edge == &edge) && now.duration_since(*ts) < CACHE_TTL
        });
        inner.entries.insert(0, (tag, edge, now));
        inner.entries.truncate(MAX_CACHED_HITS);
    }

    /// Removes a failing clean-edge endpoint from cache.
    pub fn invalidate(&self, edge: SocketAddr) {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        inner
            .entries
            .retain(|(_, existing_edge, _)| *existing_edge != edge);
    }

    /// Returns cached hits first, or probes `CLOUDFLARE_EDGE_POOL` across `ports` when empty.
    pub async fn get_or_discover(
        &self,
        blocked_ip: Option<IpAddr>,
        ports: &[u16],
        timeout: Duration,
        protector: SharedProtector,
    ) -> Vec<SocketAddr> {
        self.get_or_discover_filtered(blocked_ip, ports, true, timeout, protector)
            .await
    }

    /// Returns cached hits filtered by `ports` and `allow_ipv6`, or probes `CLOUDFLARE_EDGE_POOL`.
    pub async fn get_or_discover_filtered(
        &self,
        blocked_ip: Option<IpAddr>,
        ports: &[u16],
        allow_ipv6: bool,
        timeout: Duration,
        protector: SharedProtector,
    ) -> Vec<SocketAddr> {
        let cached = self.cached_for_blocked_filtered(blocked_ip, ports, allow_ipv6);
        if !cached.is_empty() {
            return cached;
        }
        let discovered: Vec<SocketAddr> =
            discover_reachable_cloudflare_edge(blocked_ip, ports, timeout, protector)
                .await
                .into_iter()
                .filter(|sa| allow_ipv6 || sa.is_ipv4())
                .collect();
        // Insert slowest-to-fastest because `record_success` prepends at index 0.
        for &edge in discovered.iter().take(4).rev() {
            self.record_success(blocked_ip, edge);
        }
        discovered
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discord_host_filter_matches_expected_domains() {
        assert!(is_cloudflare_discord_eligible_host("discord.com"));
        assert!(is_cloudflare_discord_eligible_host("Gateway.Discord.GG."));
        assert!(is_cloudflare_discord_eligible_host("cdn.discordapp.com"));
        assert!(is_cloudflare_discord_eligible_host("media.discordapp.net"));
        assert!(!is_cloudflare_discord_eligible_host("youtube.com"));
        assert!(!is_cloudflare_discord_eligible_host("telegram.org"));
        assert!(!is_cloudflare_discord_eligible_host(""));
    }

    #[test]
    fn prioritize_cf_edges_excludes_blocked_and_keeps_diverse_prefixes_and_v6() {
        let blocked = IpAddr::V4(Ipv4Addr::new(104, 16, 12, 34));
        let ordered = prioritize_cf_edge_candidates(CLOUDFLARE_EDGE_POOL, Some(blocked), 10);
        assert_eq!(ordered.len(), 10);
        assert!(!ordered.contains(&blocked));
        // Should avoid 104.16.x.x first because it shares /16 with blocked.
        assert!(!is_same_cf_prefix(ordered[0], blocked));
        assert!(ordered.iter().any(|ip| ip.is_ipv6()));
        assert!(ordered.iter().any(|ip| ip.is_ipv4()));
    }

    #[test]
    fn cache_records_and_invalidates_edges() {
        let cache = CloudflareEdgeFallbackCache::new();
        let blocked = IpAddr::V4(Ipv4Addr::new(162, 159, 135, 42));
        let clean = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 67, 0, 1)), 8443);
        cache.record_success(Some(blocked), clean);

        let hits = cache.cached_for_blocked(Some(blocked));
        assert_eq!(hits, vec![clean]);

        cache.invalidate(clean);
        assert!(cache.cached_for_blocked(Some(blocked)).is_empty());
    }

    #[test]
    fn is_cloudflare_ip_classifies_as13335_v4_and_v6() {
        assert!(is_cloudflare_ip(IpAddr::V4(Ipv4Addr::new(104, 18, 1, 2))));
        assert!(is_cloudflare_ip(IpAddr::V4(Ipv4Addr::new(172, 67, 10, 20))));
        assert!(is_cloudflare_ip(IpAddr::V4(Ipv4Addr::new(
            162, 159, 135, 42
        ))));
        assert!(is_cloudflare_ip(IpAddr::V4(Ipv4Addr::new(188, 114, 97, 3))));
        assert!(is_cloudflare_ip(IpAddr::V6(Ipv6Addr::new(
            0x2606, 0x4700, 0x3030, 0, 0, 0, 0x6815, 0x1234
        ))));
        assert!(!is_cloudflare_ip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
        assert!(!is_cloudflare_ip(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9))));
        assert!(!is_cloudflare_ip(IpAddr::V4(Ipv4Addr::new(
            77, 88, 55, 242
        ))));
        assert!(!is_cloudflare_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));
    }

    #[test]
    fn regression_pool_excludes_public_dns_and_gen_reset_is_monotonic() {
        assert!(!CLOUDFLARE_EDGE_POOL.contains(&IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));
        assert!(!CLOUDFLARE_EDGE_POOL.contains(&IpAddr::V4(Ipv4Addr::new(1, 0, 0, 1))));
        assert!(!is_cloudflare_ip(IpAddr::V4(Ipv4Addr::new(1, 1, 0, 5))));
        assert!(is_cloudflare_ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));

        let cache = CloudflareEdgeFallbackCache::default();
        assert!(cache.reset_if_stale_gen(5));
        assert!(!cache.reset_if_stale_gen(3));
        assert!(cache.reset_if_stale_gen(5));
        assert!(cache.reset_if_stale_gen(6));
    }
}
