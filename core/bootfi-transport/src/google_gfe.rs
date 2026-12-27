use crate::dns::{build_dns_query, extract_dns_answers, resolve_dns_doh_with_desync_fallback};
use crate::error::TransportError;
use crate::socket::{
    connect_tcp_protected, connect_tcp_protected_with_opts, SharedProtector, SocketProtector,
};
use crate::tls::TlsClientProfile;
use bootfi_model::is_private_or_lan_ip;
use parking_lot::Mutex;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::task::JoinSet;

const DEFAULT_GFE_DOH: [([u8; 4], &str, &str); 5] = [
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

const GFE_SEED_HOSTS: [&str; 5] = [
    "googleapis.com",
    "www.youtube.com",
    "youtube.com",
    "i.ytimg.com",
    "yt3.ggpht.com",
];

/// Static multi-`/20` + IPv6 Google Front End fallback VIPs used when mobile carriers block all DoH.
pub const STATIC_GFE_FALLBACK_IPS: [IpAddr; 10] = [
    IpAddr::V4(Ipv4Addr::new(142, 250, 74, 142)),
    IpAddr::V4(Ipv4Addr::new(142, 250, 185, 78)),
    IpAddr::V4(Ipv4Addr::new(142, 251, 32, 46)),
    IpAddr::V4(Ipv4Addr::new(172, 217, 16, 46)),
    IpAddr::V4(Ipv4Addr::new(216, 58, 208, 110)),
    IpAddr::V4(Ipv4Addr::new(142, 250, 23, 147)),
    IpAddr::V4(Ipv4Addr::new(173, 194, 222, 100)),
    IpAddr::V4(Ipv4Addr::new(142, 250, 150, 100)),
    IpAddr::V6(Ipv6Addr::new(
        0x2a00, 0x1450, 0x4001, 0x0800, 0, 0, 0, 0x200e,
    )),
    IpAddr::V6(Ipv6Addr::new(
        0x2a00, 0x1450, 0x4010, 0x0c00, 0, 0, 0, 0x0064,
    )),
];
const MAX_PREFIX_CACHE_ENTRIES: usize = 64;
const PREFIX_CACHE_TTL: Duration = Duration::from_secs(300);
const POOL_CACHE_TTL: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum PrefixKey {
    V4(u32),
    V6([u16; 3]),
}

fn prefix_key(ip: IpAddr) -> PrefixKey {
    match ip {
        IpAddr::V4(v4) => PrefixKey::V4(u32::from(v4) & 0xffff_f000),
        IpAddr::V6(v6) => {
            let s = v6.segments();
            PrefixKey::V6([s[0], s[1], s[2]])
        }
    }
}

fn host_matches_domain_or_sub(host: &str, domain: &str) -> bool {
    host == domain
        || host
            .strip_suffix(domain)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

/// Returns true for YouTube/Google API hostnames served interchangeably by Google Front End (GFE)
/// clusters, excluding media-specific `*.googlevideo.com` GGC caches.
pub fn is_google_gfe_eligible_host(host: &str) -> bool {
    let norm = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if norm.is_empty() || host_matches_domain_or_sub(&norm, "googlevideo.com") {
        return false;
    }
    host_matches_domain_or_sub(&norm, "googleapis.com")
        || host_matches_domain_or_sub(&norm, "youtube.com")
        || norm == "youtu.be"
        || host_matches_domain_or_sub(&norm, "ytimg.com")
        || host_matches_domain_or_sub(&norm, "ggpht.com")
}

/// Returns true when two IP addresses fall in the same blocked IPv4 `/20` or IPv6 `/48` prefix.
pub fn is_same_blocked_prefix(a: IpAddr, b: IpAddr) -> bool {
    prefix_key(a) == prefix_key(b)
}

async fn query_doh_ips_for_host(
    host: &str,
    doh_list: &[(SocketAddr, String, String)],
    timeout: Duration,
    protector: Arc<dyn SocketProtector>,
) -> Vec<IpAddr> {
    let tls = TlsClientProfile::default();
    let deadline = tokio::time::Instant::now() + timeout;
    let mut set = JoinSet::new();
    for (doh_sa, doh_host, doh_path) in doh_list {
        for qtype in [1u16, 28u16] {
            let tx_id: u16 = rand::random();
            let Ok(query) = build_dns_query(tx_id, host, qtype) else {
                continue;
            };
            let sa = *doh_sa;
            let h = doh_host.clone();
            let p = doh_path.clone();
            let tls_c = tls.clone();
            let prot_c = Arc::clone(&protector);
            let per_req = timeout.clamp(Duration::from_millis(450), Duration::from_millis(900));
            set.spawn(async move {
                let mut found = Vec::with_capacity(4);
                if let Ok(resp) = resolve_dns_doh_with_desync_fallback(
                    sa,
                    &h,
                    &p,
                    &query,
                    &tls_c,
                    per_req,
                    prot_c.as_ref(),
                )
                .await
                {
                    if let Some((ips, _)) = extract_dns_answers(&resp) {
                        for ip in ips {
                            if !is_private_or_lan_ip(ip) && !found.contains(&ip) {
                                found.push(ip);
                            }
                        }
                    }
                }
                found
            });
        }
    }
    let mut out = Vec::with_capacity(8);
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
                    if !out.contains(&ip) {
                        prefixes.insert(prefix_key(ip));
                        out.push(ip);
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
    out
}

fn prioritize_gfe_candidates(
    raw_ips: Vec<IpAddr>,
    blocked_ip: Option<IpAddr>,
    max_ips: usize,
) -> Vec<IpAddr> {
    if max_ips == 0 {
        return Vec::new();
    }
    let mut v4_unique_prefix = Vec::new();
    let mut v4_extra = Vec::new();
    let mut v6 = Vec::new();
    let mut seen_ips = HashSet::new();
    let mut seen_prefixes = HashSet::new();

    for ip in raw_ips {
        if is_private_or_lan_ip(ip) {
            continue;
        }
        if blocked_ip.is_some_and(|b| is_same_blocked_prefix(ip, b)) {
            continue;
        }
        if !seen_ips.insert(ip) {
            continue;
        }
        if ip.is_ipv4() {
            if seen_prefixes.insert(prefix_key(ip)) {
                v4_unique_prefix.push(ip);
            } else {
                v4_extra.push(ip);
            }
        } else {
            v6.push(ip);
        }
    }

    let mut ordered = Vec::with_capacity(v4_unique_prefix.len() + v4_extra.len() + v6.len());
    ordered.extend(v4_unique_prefix);
    ordered.extend(v4_extra);
    ordered.extend(v6);
    // Keep IPv4-first ordering while preserving at least one IPv6 candidate before truncating.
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

async fn resolve_gfe_pool(
    doh_endpoints: &[(SocketAddr, &str, &str)],
    timeout: Duration,
    protector: &SharedProtector,
) -> Vec<IpAddr> {
    let doh_list: Vec<(SocketAddr, String, String)> = if doh_endpoints.is_empty() {
        DEFAULT_GFE_DOH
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
            .map(|(sa, h, p)| (*sa, (*h).to_string(), (*p).to_string()))
            .collect()
    };

    let overall_budget = timeout.clamp(Duration::from_millis(700), Duration::from_millis(1500));
    let deadline = tokio::time::Instant::now() + overall_budget;
    let mut set = JoinSet::new();
    for seed in GFE_SEED_HOSTS {
        let doh_c = doh_list.clone();
        let prot_c = Arc::clone(protector);
        set.spawn(
            async move { query_doh_ips_for_host(seed, &doh_c, overall_budget, prot_c).await },
        );
    }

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
                        prefixes.insert(prefix_key(ip));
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
    for ip in STATIC_GFE_FALLBACK_IPS {
        if !merged.contains(&ip) {
            merged.push(ip);
        }
    }
    prioritize_gfe_candidates(merged, None, 16)
}

/// Discovers a reachable alternative Google Front End IP (excluding `blocked_ip`'s `/20` or `/48`)
/// and verifies TCP reachability on `port`.
pub async fn discover_reachable_google_gfe_ip(
    blocked_ip: IpAddr,
    port: u16,
    doh_endpoints: &[(SocketAddr, &str, &str)],
    timeout: Duration,
    protector: SharedProtector,
) -> Option<IpAddr> {
    let pool = resolve_gfe_pool(doh_endpoints, timeout, &protector).await;
    let candidates: Vec<IpAddr> = prioritize_gfe_candidates(pool, Some(blocked_ip), 8);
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

#[derive(Default)]
struct GfeCacheInner {
    net_gen: u64,
    prefix_to_ip: HashMap<PrefixKey, (IpAddr, Instant)>,
    pool: Option<(u64, Instant, Vec<IpAddr>)>,
}

/// Thread-safe, network-generation-scoped cache mapping blackholed Google VIP prefixes
/// (`/20` IPv4 or `/48` IPv6) to reachable Google Front End IPs.
#[derive(Debug, Default)]
pub struct GoogleGfeFallbackCache {
    inner: Mutex<GfeCacheInner>,
}

impl std::fmt::Debug for GfeCacheInner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GfeCacheInner")
            .field("net_gen", &self.net_gen)
            .field("prefix_entries", &self.prefix_to_ip.len())
            .finish()
    }
}

impl GoogleGfeFallbackCache {
    fn sync_gen(inner: &mut GfeCacheInner, net_gen: u64) -> bool {
        if net_gen < inner.net_gen {
            return false;
        }
        if net_gen > inner.net_gen {
            inner.net_gen = net_gen;
            inner.prefix_to_ip.clear();
            inner.pool = None;
        }
        true
    }

    /// Returns a freshly cached reachable GFE IP for `blocked_ip`'s prefix in `net_gen`, if any.
    pub fn cached_ip(&self, net_gen: u64, blocked_ip: IpAddr) -> Option<IpAddr> {
        let mut inner = self.inner.lock();
        if !Self::sync_gen(&mut inner, net_gen) {
            return None;
        }
        let key = prefix_key(blocked_ip);
        let (ip, recorded_at) = *inner.prefix_to_ip.get(&key)?;
        if recorded_at.elapsed() > PREFIX_CACHE_TTL {
            inner.prefix_to_ip.remove(&key);
            return None;
        }
        Some(ip)
    }

    /// Records a working GFE IP for `blocked_ip`'s prefix within `net_gen`.
    pub fn record_working_ip(&self, net_gen: u64, blocked_ip: IpAddr, gfe_ip: IpAddr) {
        if is_private_or_lan_ip(gfe_ip) || is_same_blocked_prefix(blocked_ip, gfe_ip) {
            return;
        }
        let mut inner = self.inner.lock();
        if !Self::sync_gen(&mut inner, net_gen) {
            return;
        }
        let key = prefix_key(blocked_ip);
        if inner.prefix_to_ip.len() >= MAX_PREFIX_CACHE_ENTRIES
            && !inner.prefix_to_ip.contains_key(&key)
        {
            let now = Instant::now();
            inner
                .prefix_to_ip
                .retain(|_, (_, ts)| now.saturating_duration_since(*ts) <= PREFIX_CACHE_TTL);
            if inner.prefix_to_ip.len() >= MAX_PREFIX_CACHE_ENTRIES {
                if let Some(oldest_key) = inner
                    .prefix_to_ip
                    .iter()
                    .min_by_key(|(_, (_, ts))| *ts)
                    .map(|(k, _)| *k)
                {
                    inner.prefix_to_ip.remove(&oldest_key);
                }
            }
        }
        inner.prefix_to_ip.insert(key, (gfe_ip, Instant::now()));
    }

    /// Evicts `gfe_ip` from both prefix cache and GFE candidate pool after a connection failure.
    pub fn invalidate_gfe_ip(&self, net_gen: u64, gfe_ip: IpAddr) {
        let mut inner = self.inner.lock();
        if !Self::sync_gen(&mut inner, net_gen) {
            return;
        }
        inner.prefix_to_ip.retain(|_, (ip, _)| *ip != gfe_ip);
        if let Some((_, _, ref mut pool)) = inner.pool {
            pool.retain(|ip| *ip != gfe_ip);
        }
    }

    async fn resolve_pool_cached(
        &self,
        net_gen: u64,
        timeout: Duration,
        protector: &SharedProtector,
    ) -> Vec<IpAddr> {
        {
            let mut inner = self.inner.lock();
            if !Self::sync_gen(&mut inner, net_gen) {
                return STATIC_GFE_FALLBACK_IPS.to_vec();
            }
            if let Some((gen, fetched_at, ref pool)) = inner.pool {
                if gen == net_gen && fetched_at.elapsed() <= POOL_CACHE_TTL && !pool.is_empty() {
                    return pool.clone();
                }
            }
        }

        let resolved = resolve_gfe_pool(&[], timeout, protector).await;
        if !resolved.is_empty() {
            let mut inner = self.inner.lock();
            if inner.net_gen == net_gen {
                inner.pool = Some((net_gen, Instant::now(), resolved.clone()));
            }
        }
        resolved
    }
}

/// Connects to a cached or freshly discovered reachable GFE/VIP endpoint.
#[derive(Clone)]
pub struct FallbackConnectReq {
    pub net_gen: u64,
    pub blocked_ip: IpAddr,
    pub port: u16,
    pub allow_ipv6: bool,
    pub timeout: Duration,
    pub protector: SharedProtector,
    pub tcp_mss: Option<u16>,
    pub tcp_window_clamp: Option<u32>,
}

impl GoogleGfeFallbackCache {
    /// Connects to a cached or freshly discovered reachable GFE IP avoiding `blocked_ip`'s prefix.
    pub async fn resolve_and_connect(
        &self,
        mut req: FallbackConnectReq,
    ) -> Result<(TcpStream, IpAddr), TransportError> {
        req.allow_ipv6 = true;
        self.resolve_and_connect_with_family(req).await
    }

    /// Connects to a cached or freshly discovered reachable GFE IP honoring `allow_ipv6`.
    pub async fn resolve_and_connect_with_family(
        &self,
        req: FallbackConnectReq,
    ) -> Result<(TcpStream, IpAddr), TransportError> {
        let FallbackConnectReq {
            net_gen,
            blocked_ip,
            port,
            allow_ipv6,
            timeout,
            protector,
            tcp_mss,
            tcp_window_clamp,
        } = req;
        if let Some(cached) = self.cached_ip(net_gen, blocked_ip) {
            if allow_ipv6 || cached.is_ipv4() {
                match connect_tcp_protected_with_opts(
                    SocketAddr::new(cached, port),
                    timeout,
                    protector.as_ref(),
                    true,
                    tcp_mss,
                    tcp_window_clamp,
                )
                .await
                {
                    Ok(stream) => return Ok((stream, cached)),
                    Err(_) => self.invalidate_gfe_ip(net_gen, cached),
                }
            }
        }

        let pool = self
            .resolve_pool_cached(net_gen, timeout, &protector)
            .await
            .into_iter()
            .filter(|ip| allow_ipv6 || ip.is_ipv4())
            .collect();
        let candidates: Vec<IpAddr> = prioritize_gfe_candidates(pool, Some(blocked_ip), 6);
        if candidates.is_empty() {
            return Err(TransportError::Protocol(
                "No alternate Google GFE candidates available".to_string(),
            ));
        }

        let mut race = JoinSet::new();
        for cand_ip in candidates {
            let prot_c = Arc::clone(&protector);
            race.spawn(async move {
                let res = connect_tcp_protected_with_opts(
                    SocketAddr::new(cand_ip, port),
                    timeout,
                    prot_c.as_ref(),
                    true,
                    tcp_mss,
                    tcp_window_clamp,
                )
                .await;
                (cand_ip, res)
            });
        }

        let mut last_err = None;
        while let Some(joined) = race.join_next().await {
            if let Ok((cand_ip, res)) = joined {
                match res {
                    Ok(stream) => {
                        race.abort_all();
                        self.record_working_ip(net_gen, blocked_ip, cand_ip);
                        return Ok((stream, cand_ip));
                    }
                    Err(err) => last_err = Some(err),
                }
            }
        }

        Err(last_err.unwrap_or_else(|| {
            TransportError::Protocol("All Google GFE fallback attempts failed".to_string())
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::NoopProtector;
    use std::net::Ipv6Addr;
    use tokio::net::TcpListener;

    #[test]
    fn gfe_host_filter_allows_youtube_googleapis_and_blocks_googlevideo() {
        assert!(is_google_gfe_eligible_host("youtubei.googleapis.com"));
        assert!(is_google_gfe_eligible_host("YOUTUBEI.GOOGLEAPIS.COM."));
        assert!(is_google_gfe_eligible_host("jnn-pa.googleapis.com"));
        assert!(is_google_gfe_eligible_host("play.googleapis.com"));
        assert!(is_google_gfe_eligible_host(
            "youtubeembeddedplayer.googleapis.com"
        ));
        assert!(is_google_gfe_eligible_host("www.youtube.com"));
        assert!(is_google_gfe_eligible_host("i.ytimg.com"));
        assert!(is_google_gfe_eligible_host("yt3.ggpht.com"));
        assert!(is_google_gfe_eligible_host("youtu.be"));

        assert!(!is_google_gfe_eligible_host("redirector.googlevideo.com"));
        assert!(!is_google_gfe_eligible_host(
            "rr1---sn-test.googlevideo.com"
        ));
        assert!(!is_google_gfe_eligible_host("googlevideo.com"));
        assert!(!is_google_gfe_eligible_host("notyoutube.com"));
        assert!(!is_google_gfe_eligible_host("discord.com"));
        assert!(!is_google_gfe_eligible_host(""));
    }

    #[test]
    fn blocked_prefix_groups_v4_20_and_v6_48() {
        let a = IpAddr::V4(Ipv4Addr::new(172, 217, 112, 4));
        let b = IpAddr::V4(Ipv4Addr::new(172, 217, 119, 4));
        let c = IpAddr::V4(Ipv4Addr::new(142, 250, 23, 147));
        assert!(is_same_blocked_prefix(a, b));
        assert!(!is_same_blocked_prefix(a, c));

        let v6a = IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x4841, 0x0400, 0, 0, 0, 0));
        let v6b = IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x4841, 0x0500, 0, 0, 0, 1));
        let v6c = IpAddr::V6(Ipv6Addr::new(0x2a00, 0x1450, 0x4010, 0x0800, 0, 0, 0, 1));
        assert!(is_same_blocked_prefix(v6a, v6b));
        assert!(!is_same_blocked_prefix(v6a, v6c));
    }

    #[test]
    fn gfe_cache_hit_invalidate_and_generation_reset_work() {
        let cache = GoogleGfeFallbackCache::default();
        let blocked_vip = IpAddr::V4(Ipv4Addr::new(172, 217, 114, 4));
        let same_block_vip = IpAddr::V4(Ipv4Addr::new(172, 217, 118, 4));
        let working_gfe = IpAddr::V4(Ipv4Addr::new(142, 250, 23, 147));

        assert_eq!(cache.cached_ip(1, blocked_vip), None);

        // Refuses recording an IP in the same blocked /20 prefix or private range.
        cache.record_working_ip(1, blocked_vip, same_block_vip);
        cache.record_working_ip(1, blocked_vip, IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)));
        assert_eq!(cache.cached_ip(1, blocked_vip), None);

        cache.record_working_ip(1, blocked_vip, working_gfe);
        assert_eq!(cache.cached_ip(1, blocked_vip), Some(working_gfe));
        assert_eq!(cache.cached_ip(1, same_block_vip), Some(working_gfe));

        // Invalidating removes it from the current generation.
        cache.invalidate_gfe_ip(1, working_gfe);
        assert_eq!(cache.cached_ip(1, blocked_vip), None);

        // Advancing network generation resets old mappings.
        cache.record_working_ip(1, blocked_vip, working_gfe);
        assert_eq!(cache.cached_ip(2, blocked_vip), None);
    }

    #[tokio::test]
    async fn gfe_cache_resolve_and_connect_uses_cached_ip() -> Result<(), Box<dyn std::error::Error>>
    {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let local_port = listener.local_addr()?.port();
        let blocked_vip = IpAddr::V4(Ipv4Addr::new(172, 217, 114, 4));
        let cache = GoogleGfeFallbackCache::default();
        {
            let mut inner = cache.inner.lock();
            inner.net_gen = 7;
            inner.prefix_to_ip.insert(
                prefix_key(blocked_vip),
                (IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), Instant::now()),
            );
        }

        let accept_task = tokio::spawn(async move { listener.accept().await });
        let protector: SharedProtector = Arc::new(NoopProtector);
        let (stream, connected_ip) = cache
            .resolve_and_connect(FallbackConnectReq {
                net_gen: 7,
                blocked_ip: blocked_vip,
                port: local_port,
                allow_ipv6: true,
                timeout: Duration::from_millis(1000),
                protector,
                tcp_mss: None,
                tcp_window_clamp: None,
            })
            .await?;
        assert_eq!(connected_ip, IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)));
        drop(stream);
        assert!(accept_task.await?.is_ok());
        Ok(())
    }

    #[test]
    fn prioritize_gfe_candidates_keeps_ipv6_under_truncation() {
        let mut raw = vec![
            IpAddr::V4(Ipv4Addr::new(142, 250, 74, 142)),
            IpAddr::V4(Ipv4Addr::new(142, 250, 185, 78)),
            IpAddr::V4(Ipv4Addr::new(142, 251, 32, 46)),
            IpAddr::V4(Ipv4Addr::new(172, 217, 16, 46)),
            IpAddr::V4(Ipv4Addr::new(216, 58, 208, 110)),
            IpAddr::V4(Ipv4Addr::new(142, 250, 23, 147)),
            IpAddr::V4(Ipv4Addr::new(173, 194, 222, 100)),
        ];
        let v6 = IpAddr::V6(Ipv6Addr::new(
            0x2a00, 0x1450, 0x4001, 0x0800, 0, 0, 0, 0x200e,
        ));
        raw.push(v6);

        let selected = prioritize_gfe_candidates(raw, None, 6);
        assert_eq!(selected.len(), 6);
        assert!(selected.contains(&v6));
    }

    #[test]
    fn static_gfe_fallback_ips_cover_multiple_prefixes() {
        let filtered = prioritize_gfe_candidates(
            STATIC_GFE_FALLBACK_IPS.to_vec(),
            Some(IpAddr::V4(Ipv4Addr::new(142, 250, 74, 1))),
            8,
        );
        assert!(!filtered.is_empty());
        assert!(filtered.iter().any(IpAddr::is_ipv6));
        assert!(filtered.iter().any(IpAddr::is_ipv4));
    }
}
