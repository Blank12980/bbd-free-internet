//! Opt-in `ProxyIP` / `EdgeTunnel` / generic HTTP proxy pool fetcher & health rotator.
//!
//! Security boundaries:
//! - Only `https://` source URLs are accepted (plain `http://` only for literal loopback IPs in tests).
//! - All resolved/parsed entries reject private/LAN/unspecified/mapped IPs via `is_private_or_lan_ip`.
//! - Responses are bounded (`<= 256 KiB`, `<= 512` entries) with explicit timeouts.
//! - Does NOT hardcode scraping of undocumented proprietary Opera Proxy APIs.

use crate::error::TransportError;
use crate::socket::SocketProtector;
use crate::tls::TlsClientProfile;
use crate::wss_relay::{
    connect_wss_tcp_relay_with_options, dial_relay_stream, resolve_relay_candidates,
    BoxedAsyncStream, RelayConnectMeta, WssTcpTunnelStream,
};
use crate::xhttp::{parse_xhttp_relay_url, read_http_body_bounded, read_http_response_head};
use bootfi_model::{
    is_private_or_lan_ip, LocalCompatProfile, ProxyPoolConfig, ProxyPoolKind, TcpDesyncMode,
    WssRelayConfig,
};
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;

const MAX_POOL_BODY_BYTES: usize = 256 * 1024;
const MAX_POOL_ENTRIES: usize = 512;

/// One validated public proxy/edge endpoint imported from a user-supplied pool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyPoolEntry {
    pub host: String,
    pub port: u16,
}

impl ProxyPoolEntry {
    pub fn as_host_port(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// Parses plain-text or Base64-encoded proxy subscription URI lists (`vless://`, `hy2://`,
/// `hysteria2://`, `anytls://`, `tt://`, `socks5://`, `https://`), bounded to `<= 256 KiB` / `<= 512`.
pub fn parse_subscription_uris(raw: &str, max_entries: usize) -> Vec<String> {
    use base64::Engine as _;
    let cap = max_entries.clamp(1, MAX_POOL_ENTRIES);
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_POOL_BODY_BYTES {
        return Vec::new();
    }
    const SCHEMES: &[&str] = &[
        "vless://",
        "hy2://",
        "hysteria2://",
        "anytls://",
        "tt://",
        "socks5://",
        "socks5h://",
        "https://",
        "wss://",
    ];
    let has_plain_uri = SCHEMES.iter().any(|s| trimmed.contains(s));
    let decoded_owned;
    let body = if has_plain_uri {
        trimmed
    } else {
        let compact: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(&compact)
            .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(&compact))
            .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&compact));
        let Ok(b) = bytes else {
            return Vec::new();
        };
        decoded_owned = String::from_utf8_lossy(&b).into_owned();
        &decoded_owned
    };
    let mut out = Vec::new();
    for line in body.lines() {
        if out.len() >= cap {
            break;
        }
        let s = line.trim();
        if s.is_empty() || !SCHEMES.iter().any(|p| s.starts_with(p)) {
            continue;
        }
        // Reject literal private/LAN hosts inside URIs.
        if let Some((_, rest)) = s.split_once("://") {
            let authority_full = rest.split(['/', '?', '#']).next().unwrap_or("");
            let authority = authority_full
                .rsplit_once('@')
                .map(|(_, r)| r)
                .unwrap_or(authority_full);
            let host = if let Some(h) = authority
                .strip_prefix('[')
                .and_then(|r| r.split(']').next())
            {
                h
            } else {
                authority.split(':').next().unwrap_or("")
            };
            let lower_host = host.trim_end_matches('.').to_ascii_lowercase();
            if lower_host == "localhost"
                || lower_host.ends_with(".localhost")
                || lower_host.ends_with(".local")
                || lower_host.parse::<IpAddr>().is_ok_and(is_private_or_lan_ip)
            {
                continue;
            }
        }
        if !out.iter().any(|existing| existing == s) {
            out.push(s.to_string());
        }
    }
    out
}

/// Parses newline/comma/JSON-array lists of `ip[:port]` or `host[:port]` entries.
/// Rejects malformed lines and private/LAN literal IP addresses.
pub fn parse_proxy_pool_entries(
    raw: &str,
    default_port: u16,
    max_entries: usize,
) -> Vec<ProxyPoolEntry> {
    let cap = max_entries.clamp(1, MAX_POOL_ENTRIES);
    let mut out = Vec::new();
    let trimmed = raw.trim();

    let candidates: Vec<String> = if trimmed.starts_with('[') {
        serde_json::from_str::<Vec<String>>(trimmed).unwrap_or_default()
    } else {
        trimmed
            .lines()
            .flat_map(|line| {
                let before_comment = line.split('#').next().unwrap_or("");
                before_comment.split(',')
            })
            .map(str::trim)
            .map(str::to_string)
            .collect()
    };

    for item in candidates {
        if out.len() >= cap {
            break;
        }
        let s = item.trim();
        if s.is_empty() {
            continue;
        }
        let parsed = if let Some(rest) = s.strip_prefix('[') {
            rest.split_once(']').and_then(|(ip, tail)| {
                let port = tail
                    .strip_prefix(':')
                    .and_then(|p| p.parse::<u16>().ok())
                    .filter(|&p| p > 0)
                    .unwrap_or(default_port);
                ip.parse::<IpAddr>()
                    .ok()
                    .filter(|a| !is_private_or_lan_ip(*a))
                    .map(|a| ProxyPoolEntry {
                        host: a.to_string(),
                        port,
                    })
            })
        } else if let Some((h, p)) = s.rsplit_once(':') {
            if !h.is_empty() && !h.contains(':') {
                p.parse::<u16>().ok().filter(|&n| n > 0).and_then(|port| {
                    if let Ok(ip) = h.parse::<IpAddr>() {
                        (!is_private_or_lan_ip(ip)).then(|| ProxyPoolEntry {
                            host: ip.to_string(),
                            port,
                        })
                    } else if is_valid_pool_hostname(h) {
                        Some(ProxyPoolEntry {
                            host: h.to_ascii_lowercase(),
                            port,
                        })
                    } else {
                        None
                    }
                })
            } else {
                s.parse::<IpAddr>()
                    .ok()
                    .filter(|a| !is_private_or_lan_ip(*a))
                    .map(|a| ProxyPoolEntry {
                        host: a.to_string(),
                        port: default_port,
                    })
            }
        } else if let Ok(ip) = s.parse::<IpAddr>() {
            (!is_private_or_lan_ip(ip)).then(|| ProxyPoolEntry {
                host: ip.to_string(),
                port: default_port,
            })
        } else if is_valid_pool_hostname(s) {
            Some(ProxyPoolEntry {
                host: s.to_ascii_lowercase(),
                port: default_port,
            })
        } else {
            None
        };

        if let Some(entry) = parsed {
            if !out.contains(&entry) {
                out.push(entry);
            }
        }
    }
    out
}

fn is_valid_pool_hostname(raw: &str) -> bool {
    let trimmed = raw.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 || !trimmed.contains('.') {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
        || lower.ends_with(".lan")
        || lower.ends_with(".home.arpa")
    {
        return false;
    }
    lower.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

/// Appends an `EdgeTunnel`-style `proxyip=HOST:PORT` hint onto a `wss://`/`https://` worker URL.
pub fn build_edgetunnel_worker_url(base_url: &str, entry: &ProxyPoolEntry) -> String {
    let clean = base_url.trim().trim_end_matches('&');
    let has_path_slash = clean
        .split_once("://")
        .is_some_and(|(_, r)| r.split(['?', '#']).next().is_some_and(|a| a.contains('/')));
    let with_slash = if !has_path_slash && !clean.contains('?') {
        format!("{clean}/")
    } else if !has_path_slash {
        let (head, tail) = clean.split_once('?').unwrap_or((clean, ""));
        format!("{head}/?{tail}")
    } else {
        clean.to_string()
    };
    let sep = if with_slash.contains('?') { '&' } else { '?' };
    format!("{with_slash}{sep}proxyip={}", entry.as_host_port())
}

/// Fetches and validates a remote proxy/ProxyIP pool list over HTTPS (or literal loopback HTTP in tests).
#[allow(clippy::too_many_arguments)]
pub async fn fetch_proxy_pool(
    source_url: &str,
    default_port: u16,
    max_entries: usize,
    sni_override: Option<&str>,
    auth_token: Option<&str>,
    desync_mode: TcpDesyncMode,
    allow_ipv6: bool,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<Vec<ProxyPoolEntry>, TransportError> {
    let parsed = parse_xhttp_relay_url(source_url)?;
    let (addrs, _, _) = resolve_relay_candidates(
        &parsed.host,
        parsed.port,
        allow_ipv6,
        None,
        timeout,
        protector,
    )
    .await?;
    let tls = TlsClientProfile {
        alpn_http11: true,
        ..TlsClientProfile::default()
    };
    let sni = sni_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&parsed.host);
    let auth_hdr = match auth_token.map(str::trim).filter(|t| !t.is_empty()) {
        Some(t) => {
            if t.bytes().any(|b| b < 0x20 || b == 0x7f) {
                return Err(TransportError::InvalidConfig(
                    "ProxyPool auth token contains control characters".to_string(),
                ));
            }
            format!("Authorization: Bearer {t}\r\n")
        }
        None => String::new(),
    };
    let req_target = source_url
        .split_once("://")
        .and_then(|(_, r)| r.find('/').map(|i| &r[i..]))
        .map(|p| p.split('#').next().unwrap_or(p))
        .filter(|p| !p.is_empty())
        .unwrap_or(&parsed.base_path);

    let mut last_err = TransportError::Protocol("proxy pool source unreachable".to_string());
    for (addr, _, _) in addrs.into_iter().take(4) {
        let mut stream = match dial_relay_stream(
            addr,
            parsed.use_tls,
            sni,
            &tls,
            &LocalCompatProfile::default(),
            desync_mode,
            None,
            true,
            timeout,
            protector,
        )
        .await
        {
            Ok((s, _)) => s,
            Err(e @ TransportError::TlsCert(_)) => return Err(e),
            Err(e) => {
                last_err = e;
                continue;
            }
        };
        let req = format!(
            "GET {req_target} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nAccept: text/plain, application/json\r\n{auth_hdr}\r\n",
            parsed.host_header()
        );
        if tokio::time::timeout(timeout, async {
            stream.write_all(req.as_bytes()).await?;
            stream.flush().await
        })
        .await
        .map_err(|_| TransportError::Timeout("proxy pool GET timed out".to_string()))
        .and_then(|r| r.map_err(TransportError::Io))
        .is_err()
        {
            continue;
        }
        let head = match read_http_response_head(&mut stream, timeout, "ProxyPool").await {
            Ok(h) => h,
            Err(e) => {
                last_err = e;
                continue;
            }
        };
        if head.status == 401 || head.status == 403 {
            return Err(TransportError::Auth(format!(
                "ProxyPool rejected credentials (HTTP {})",
                head.status
            )));
        }
        if head.status != 200 {
            last_err = TransportError::Protocol(format!(
                "ProxyPool unexpected HTTP status {}",
                head.status
            ));
            continue;
        }
        let body = match read_http_body_bounded(
            &mut stream,
            &head,
            MAX_POOL_BODY_BYTES,
            timeout,
            "ProxyPool",
        )
        .await
        {
            Ok(b) => b,
            Err(e) => {
                last_err = e;
                continue;
            }
        };
        let text = String::from_utf8_lossy(&body);
        let mut entries = parse_proxy_pool_entries(&text, default_port, max_entries);
        if !allow_ipv6 {
            entries.retain(|e| e.host.parse::<IpAddr>().map_or(true, |ip| ip.is_ipv4()));
        }
        if entries.is_empty() {
            return Err(TransportError::InvalidConfig(
                "ProxyPool returned zero valid public entries".to_string(),
            ));
        }
        return Ok(entries);
    }
    Err(last_err)
}

/// Per-entry health metrics tracked inside `ProxyIpPoolCache`.
#[derive(Debug, Clone, Default)]
struct EntryHealth {
    rtt_ms: Option<u32>,
    consecutive_failures: u32,
    cooldown_until: Option<Instant>,
}

/// Thread-safe rotating cache of fetched proxy/edge entries with per-entry health ranking.
#[derive(Debug, Default)]
struct ProxyPoolCacheInner {
    items: Vec<(ProxyPoolEntry, EntryHealth)>,
    cursor: usize,
    fetched_at: Option<Instant>,
}

/// Thread-safe rotating cache of fetched proxy/edge entries with per-entry health ranking.
#[derive(Debug, Default)]
pub struct ProxyIpPoolCache {
    state: Mutex<ProxyPoolCacheInner>,
}

impl ProxyIpPoolCache {
    pub fn update(&self, entries: Vec<ProxyPoolEntry>) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let old_health: std::collections::HashMap<String, EntryHealth> = guard
            .items
            .drain(..)
            .map(|(e, h)| (e.as_host_port(), h))
            .collect();
        let next = entries
            .into_iter()
            .map(|e| {
                let h = old_health
                    .get(&e.as_host_port())
                    .cloned()
                    .unwrap_or_default();
                (e, h)
            })
            .collect();
        *guard = ProxyPoolCacheInner {
            items: next,
            cursor: 0,
            fetched_at: Some(Instant::now()),
        };
    }

    pub fn update_ranked(&self, ranked: Vec<(ProxyPoolEntry, u32)>) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let next = ranked
            .into_iter()
            .map(|(e, rtt_ms)| {
                (
                    e,
                    EntryHealth {
                        rtt_ms: Some(rtt_ms),
                        consecutive_failures: 0,
                        cooldown_until: None,
                    },
                )
            })
            .collect();
        *guard = ProxyPoolCacheInner {
            items: next,
            cursor: 0,
            fetched_at: Some(Instant::now()),
        };
    }

    pub fn clear(&self) {
        *self.state.lock().unwrap_or_else(|e| e.into_inner()) = ProxyPoolCacheInner::default();
    }

    pub fn len(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .items
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn next_entry(&self) -> Option<ProxyPoolEntry> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.items.is_empty() {
            return None;
        }
        let idx = guard.cursor % guard.items.len();
        guard.cursor = guard.cursor.wrapping_add(1);
        Some(guard.items[idx].0.clone())
    }

    /// Selects up to `limit` best entries, preferring non-cooled-down entries with lowest RTT
    /// and fewest consecutive failures. Falls back to cooled-down entries if all are penalized.
    pub fn select_best_entries(&self, limit: usize) -> Vec<ProxyPoolEntry> {
        let cap = limit.max(1);
        let now = Instant::now();
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.items.is_empty() {
            return Vec::new();
        }
        let healthy: Vec<&(ProxyPoolEntry, EntryHealth)> = guard
            .items
            .iter()
            .filter(|(_, h)| h.cooldown_until.is_none_or(|until| now >= until))
            .collect();
        let mut pool = if healthy.is_empty() {
            guard.items.iter().collect::<Vec<_>>()
        } else {
            healthy
        };
        pool.sort_by_key(|(_, h)| (h.consecutive_failures, h.rtt_ms.unwrap_or(u32::MAX / 2)));
        pool.into_iter().take(cap).map(|(e, _)| e.clone()).collect()
    }

    /// Records the dial/probe outcome for `entry`.
    pub fn record_outcome(&self, entry: &ProxyPoolEntry, outcome: Result<u32, ()>) {
        let key = entry.as_host_port();
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((_, h)) = guard
            .items
            .iter_mut()
            .find(|(e, _)| e.as_host_port() == key)
        {
            match outcome {
                Ok(rtt_ms) => {
                    h.rtt_ms = Some(match h.rtt_ms {
                        Some(prev) => ((u64::from(prev) * 3 + u64::from(rtt_ms)) / 4) as u32,
                        None => rtt_ms,
                    });
                    h.consecutive_failures = 0;
                    h.cooldown_until = None;
                }
                Err(()) => {
                    h.consecutive_failures = h.consecutive_failures.saturating_add(1);
                    let secs = match h.consecutive_failures {
                        0 | 1 => 10,
                        2 => 30,
                        3 => 90,
                        _ => 300,
                    };
                    h.cooldown_until = Some(Instant::now() + Duration::from_secs(secs));
                }
            }
        }
    }

    pub fn is_stale(&self, refresh_interval_secs: u32) -> bool {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.items.is_empty() {
            return true;
        }
        match guard.fetched_at {
            None => true,
            Some(at) => at.elapsed() >= Duration::from_secs(u64::from(refresh_interval_secs)),
        }
    }
}

/// Concurrently probes candidate pool entries (`urltest` style) and stores them sorted by RTT.
pub async fn probe_proxy_pool_urltest(
    cache: &ProxyIpPoolCache,
    entries: &[ProxyPoolEntry],
    timeout: Duration,
    protector: std::sync::Arc<dyn SocketProtector>,
) -> Vec<(ProxyPoolEntry, u32)> {
    let mut ranked = Vec::new();
    let probe_timeout = timeout.min(Duration::from_millis(2500));
    for chunk in entries.iter().take(16).collect::<Vec<_>>().chunks(4) {
        let mut set = tokio::task::JoinSet::new();
        for entry in chunk {
            let e = (*entry).clone();
            let prot = std::sync::Arc::clone(&protector);
            set.spawn(async move {
                let Ok(ip) = e.host.parse::<IpAddr>() else {
                    return None;
                };
                if is_private_or_lan_ip(ip) {
                    return None;
                }
                let sa = SocketAddr::new(ip, e.port);
                let started = Instant::now();
                match crate::socket::connect_tcp_protected(sa, probe_timeout, prot.as_ref(), true)
                    .await
                {
                    Ok(_) => Some((e, started.elapsed().as_millis() as u32)),
                    Err(_) => None,
                }
            });
        }
        while let Some(res) = set.join_next().await {
            if let Ok(Some(hit)) = res {
                ranked.push(hit);
            }
        }
    }
    ranked.sort_by_key(|(_, rtt)| *rtt);
    if !ranked.is_empty() {
        cache.update_ranked(ranked.clone());
    }
    ranked
}

/// Connects through a `ProxyPoolConfig`, reusing cached entries until stale and ranking by health.
#[allow(clippy::too_many_arguments)]
pub async fn connect_proxy_pool_cached_with_options(
    cache: &ProxyIpPoolCache,
    cfg: &ProxyPoolConfig,
    target_host: &str,
    target_port: u16,
    auth_token: Option<&str>,
    tls_profile: &TlsClientProfile,
    compat: &LocalCompatProfile,
    edge_override: Option<SocketAddr>,
    outer_desync_override: Option<crate::local_compat::DesyncStrategy>,
    timeout: Duration,
    protector: std::sync::Arc<dyn SocketProtector>,
) -> Result<(BoxedAsyncStream, RelayConnectMeta), TransportError> {
    connect_proxy_pool_cached_with_secrets(
        cache,
        cfg,
        target_host,
        target_port,
        auth_token,
        None,
        tls_profile,
        compat,
        edge_override,
        outer_desync_override,
        timeout,
        protector,
    )
    .await
}

/// Same as `connect_proxy_pool_cached_with_options` with distinct `source_auth_token` and `vless_uuid`.
#[allow(clippy::too_many_arguments)]
pub async fn connect_proxy_pool_cached_with_secrets(
    cache: &ProxyIpPoolCache,
    cfg: &ProxyPoolConfig,
    target_host: &str,
    target_port: u16,
    source_auth_token: Option<&str>,
    vless_uuid: Option<&str>,
    tls_profile: &TlsClientProfile,
    compat: &LocalCompatProfile,
    edge_override: Option<SocketAddr>,
    outer_desync_override: Option<crate::local_compat::DesyncStrategy>,
    timeout: Duration,
    protector: std::sync::Arc<dyn SocketProtector>,
) -> Result<(BoxedAsyncStream, RelayConnectMeta), TransportError> {
    if cache.is_stale(cfg.refresh_interval_secs) {
        let fetched = fetch_proxy_pool(
            &cfg.source_url,
            443,
            cfg.max_entries as usize,
            cfg.sni_override.as_deref(),
            source_auth_token,
            cfg.desync_mode,
            cfg.allow_ipv6,
            timeout,
            protector.as_ref(),
        )
        .await?;
        cache.update(fetched);
    }
    let candidates = cache.select_best_entries(4);
    if candidates.is_empty() {
        return Err(TransportError::Protocol(
            "ProxyPool cache has no valid entries".to_string(),
        ));
    }
    connect_proxy_pool_entries_with_options(
        Some(cache),
        &candidates,
        cfg,
        target_host,
        target_port,
        source_auth_token,
        vless_uuid,
        tls_profile,
        compat,
        edge_override,
        outer_desync_override,
        timeout,
        protector,
    )
    .await
}

/// Connects through a `ProxyPoolConfig` by rotating across fetched `ProxyIP` / `EdgeTunnel` / HTTP entries.
#[allow(clippy::too_many_arguments)]
pub async fn connect_proxy_pool_with_options(
    cfg: &ProxyPoolConfig,
    target_host: &str,
    target_port: u16,
    auth_token: Option<&str>,
    tls_profile: &TlsClientProfile,
    compat: &LocalCompatProfile,
    edge_override: Option<SocketAddr>,
    outer_desync_override: Option<crate::local_compat::DesyncStrategy>,
    timeout: Duration,
    protector: std::sync::Arc<dyn SocketProtector>,
) -> Result<(BoxedAsyncStream, RelayConnectMeta), TransportError> {
    let entries = fetch_proxy_pool(
        &cfg.source_url,
        443,
        cfg.max_entries as usize,
        cfg.sni_override.as_deref(),
        auth_token,
        cfg.desync_mode,
        cfg.allow_ipv6,
        timeout,
        protector.as_ref(),
    )
    .await?;
    connect_proxy_pool_entries_with_options(
        None,
        &entries,
        cfg,
        target_host,
        target_port,
        auth_token,
        None,
        tls_profile,
        compat,
        edge_override,
        outer_desync_override,
        timeout,
        protector,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn connect_proxy_pool_entries_with_options(
    cache: Option<&ProxyIpPoolCache>,
    entries: &[ProxyPoolEntry],
    cfg: &ProxyPoolConfig,
    target_host: &str,
    target_port: u16,
    worker_auth_token: Option<&str>,
    vless_uuid_opt: Option<&str>,
    tls_profile: &TlsClientProfile,
    compat: &LocalCompatProfile,
    edge_override: Option<SocketAddr>,
    outer_desync_override: Option<crate::local_compat::DesyncStrategy>,
    timeout: Duration,
    protector: std::sync::Arc<dyn SocketProtector>,
) -> Result<(BoxedAsyncStream, RelayConnectMeta), TransportError> {
    let mut last_err = TransportError::Protocol("ProxyPool entries unreachable".to_string());
    for entry in entries.iter().take(4) {
        let started = Instant::now();
        match cfg.pool_kind {
            ProxyPoolKind::EdgeTunnel if cfg.vless_uuid_ref.is_some() => {
                let Some(worker_url) = cfg.worker_url.as_deref().filter(|s| !s.trim().is_empty())
                else {
                    return Err(TransportError::InvalidConfig(
                        "ProxyPool EdgeTunnel requires worker_url".to_string(),
                    ));
                };
                let Some(uuid_str) = vless_uuid_opt
                    .or(worker_auth_token)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    return Err(TransportError::Auth(
                        "ProxyPool EdgeTunnel VLESS-WS requires UUID secret".to_string(),
                    ));
                };
                let url = build_edgetunnel_worker_url(worker_url, entry);
                let parsed = parse_xhttp_relay_url(
                    &url.replacen("wss://", "https://", 1)
                        .replacen("ws://", "http://", 1),
                )?;
                let path = url
                    .split_once("://")
                    .and_then(|(_, r)| {
                        r.find(['/', '?']).map(|i| {
                            let tail = &r[i..];
                            if tail.starts_with('/') {
                                tail.to_string()
                            } else {
                                format!("/{tail}")
                            }
                        })
                    })
                    .unwrap_or_else(|| "/".to_string());
                let vcfg = bootfi_model::VlessConfig {
                    host: parsed.host.clone(),
                    port: parsed.port,
                    uuid_ref: cfg.vless_uuid_ref.clone().unwrap_or_default(),
                    transport: bootfi_model::VlessTransport::Ws,
                    xhttp_mode: bootfi_model::XhttpMode::PacketUp,
                    path: Some(path),
                    host_header: Some(parsed.host.clone()),
                    download_url: None,
                    tls: parsed.use_tls,
                    sni: cfg
                        .sni_override
                        .clone()
                        .unwrap_or_else(|| parsed.host.clone()),
                    fingerprint: bootfi_model::TlsFingerprintPreset::Firefox,
                    sni_push_out: false,
                    reality_public_key_b64: None,
                    reality_short_id_hex: None,
                    flow: None,
                    desync_mode: cfg.desync_mode,
                    xmux_max_connections: 2,
                    xmux_max_requests: 600,
                    allow_ipv6: cfg.allow_ipv6,
                    udp_enabled: false,
                };
                let target = crate::proxy::ProxyTarget::Domain {
                    host: target_host.to_string(),
                    port: target_port,
                };
                let edge = edge_override.or_else(|| {
                    entry
                        .host
                        .parse::<IpAddr>()
                        .ok()
                        .filter(|ip| !is_private_or_lan_ip(*ip) && (cfg.allow_ipv6 || ip.is_ipv4()))
                        .map(|ip| SocketAddr::new(ip, entry.port))
                });
                match crate::vless::connect_vless_stream(
                    &vcfg,
                    uuid_str,
                    crate::vless::VlessCmd::Tcp,
                    &target,
                    edge,
                    compat,
                    tls_profile,
                    timeout,
                    std::sync::Arc::clone(&protector),
                )
                .await
                {
                    Ok((s, meta)) => {
                        if let Some(c) = cache {
                            c.record_outcome(entry, Ok(started.elapsed().as_millis() as u32));
                        }
                        return Ok((Box::new(s), meta));
                    }
                    Err(e @ TransportError::Auth(_)) | Err(e @ TransportError::TlsCert(_)) => {
                        return Err(e);
                    }
                    Err(e) => {
                        if let Some(c) = cache {
                            c.record_outcome(entry, Err(()));
                        }
                        last_err = e;
                    }
                }
            }
            ProxyPoolKind::EdgeTunnel | ProxyPoolKind::ProxyIp => {
                let Some(worker_url) = cfg.worker_url.as_deref().filter(|s| !s.trim().is_empty())
                else {
                    return Err(TransportError::InvalidConfig(
                        "ProxyPool ProxyIp/EdgeTunnel requires worker_url".to_string(),
                    ));
                };
                let url = if cfg.pool_kind == ProxyPoolKind::EdgeTunnel {
                    build_edgetunnel_worker_url(worker_url, entry)
                } else {
                    worker_url.to_string()
                };
                let edge = edge_override.or_else(|| {
                    (cfg.pool_kind == ProxyPoolKind::ProxyIp)
                        .then(|| entry.host.parse::<IpAddr>().ok())
                        .flatten()
                        .filter(|ip| !is_private_or_lan_ip(*ip) && (cfg.allow_ipv6 || ip.is_ipv4()))
                        .map(|ip| SocketAddr::new(ip, entry.port))
                });
                let relay_cfg = WssRelayConfig {
                    url,
                    backup_urls: Vec::new(),
                    sni_override: cfg.sni_override.clone(),
                    auth_token_ref: cfg.auth_token_ref.clone(),
                    desync_mode: cfg.desync_mode,
                    allow_ipv6: cfg.allow_ipv6,
                };
                match connect_wss_tcp_relay_with_options(
                    &relay_cfg,
                    target_host,
                    target_port,
                    worker_auth_token,
                    tls_profile,
                    compat,
                    edge,
                    outer_desync_override,
                    true,
                    true,
                    timeout,
                    protector.as_ref(),
                )
                .await
                {
                    Ok((s, meta)) => {
                        if let Some(c) = cache {
                            c.record_outcome(entry, Ok(started.elapsed().as_millis() as u32));
                        }
                        let s: WssTcpTunnelStream<BoxedAsyncStream> = s;
                        return Ok((Box::new(s), meta));
                    }
                    Err(e @ TransportError::Auth(_)) | Err(e @ TransportError::TlsCert(_)) => {
                        return Err(e);
                    }
                    Err(e) => {
                        if let Some(c) = cache {
                            c.record_outcome(entry, Err(()));
                        }
                        last_err = e;
                    }
                }
            }
            ProxyPoolKind::HttpProxyList => {
                let addr = match entry.host.parse::<IpAddr>() {
                    Ok(ip) if !is_private_or_lan_ip(ip) && (cfg.allow_ipv6 || ip.is_ipv4()) => {
                        SocketAddr::new(ip, entry.port)
                    }
                    _ => continue,
                };
                let target = crate::proxy::ProxyTarget::Domain {
                    host: target_host.to_string(),
                    port: target_port,
                };
                match crate::proxy::http_connect_with_compat(
                    addr,
                    &target,
                    None,
                    compat,
                    outer_desync_override,
                    timeout,
                    protector.as_ref(),
                )
                .await
                {
                    Ok(tcp) => {
                        if let Some(c) = cache {
                            c.record_outcome(entry, Ok(started.elapsed().as_millis() as u32));
                        }
                        return Ok((
                            Box::new(tcp),
                            RelayConnectMeta {
                                connected_addr: addr,
                                used_edge_override: true,
                                used_cf_clean_edge: false,
                                used_outer_desync: outer_desync_override,
                            },
                        ));
                    }
                    Err(e) => {
                        if let Some(c) = cache {
                            c.record_outcome(entry, Err(()));
                        }
                        last_err = e;
                    }
                }
            }
            ProxyPoolKind::SubscriptionUriList => {
                return Err(TransportError::InvalidConfig(
                    "SubscriptionUriList entries must be imported into concrete nodes via parse_subscription_uris".to_string(),
                ));
            }
        }
    }
    Err(last_err)
}

/// Probes a `ProxyPoolConfig` source URL and verifies at least one public entry is returned.
pub async fn probe_proxy_pool(
    cfg: &ProxyPoolConfig,
    auth_token: Option<&str>,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<u32, TransportError> {
    probe_proxy_pool_with_secrets(cfg, auth_token, None, timeout, protector).await
}

/// Probes a `ProxyPoolConfig` using separate `source_auth_token` and optional `vless_uuid`.
pub async fn probe_proxy_pool_with_secrets(
    cfg: &ProxyPoolConfig,
    source_auth_token: Option<&str>,
    _vless_uuid: Option<&str>,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<u32, TransportError> {
    let started = Instant::now();
    let entries = fetch_proxy_pool(
        &cfg.source_url,
        443,
        cfg.max_entries as usize,
        cfg.sni_override.as_deref(),
        source_auth_token,
        cfg.desync_mode,
        cfg.allow_ipv6,
        timeout,
        protector,
    )
    .await?;
    if entries.is_empty() {
        return Err(TransportError::InvalidConfig(
            "ProxyPool returned zero entries".to_string(),
        ));
    }
    Ok(started.elapsed().as_millis() as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::socket::NoopProtector;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    #[test]
    fn parse_proxy_pool_filters_private_and_supports_json_and_csv() {
        let raw = "# comment\n198.51.100.10:8443, 127.0.0.1:8080\n192.168.1.5:443\n203.0.113.5\n[2001:db8::1]:2053\n[fe80::1]:443\n";
        let list = parse_proxy_pool_entries(raw, 443, 16);
        assert_eq!(list.len(), 3);
        assert_eq!(list[0].as_host_port(), "198.51.100.10:8443");
        assert_eq!(list[1].as_host_port(), "203.0.113.5:443");
        assert_eq!(list[2].as_host_port(), "[2001:db8::1]:2053");

        let json = r#"["198.51.100.7:443","10.0.0.1:80","edge.example.com:8443"]"#;
        let from_json = parse_proxy_pool_entries(json, 443, 16);
        assert_eq!(from_json.len(), 2);
        assert_eq!(
            build_edgetunnel_worker_url("wss://w.example.com/ws", &from_json[0]),
            "wss://w.example.com/ws?proxyip=198.51.100.7:443"
        );
    }

    #[tokio::test]
    async fn fetch_proxy_pool_over_loopback_filters_private_ips() {
        let Ok(listener) = TcpListener::bind("127.0.0.1:0").await else {
            panic!("bind failed");
        };
        let Ok(addr) = listener.local_addr() else {
            panic!("addr failed");
        };
        let srv = tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut req = [0u8; 1024];
                let _ = s.read(&mut req).await;
                let body = "127.0.0.1:8080\n198.51.100.22:443\n203.0.113.8:8443\n";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            }
        });
        let entries = match fetch_proxy_pool(
            &format!("http://{addr}/pool.txt"),
            443,
            16,
            None,
            None,
            TcpDesyncMode::Auto,
            false,
            Duration::from_secs(2),
            &NoopProtector,
        )
        .await
        {
            Ok(e) => e,
            Err(e) => panic!("fetch_proxy_pool failed: {e}"),
        };
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].as_host_port(), "198.51.100.22:443");
        let _ = srv.await;
    }

    #[test]
    fn proxy_pool_cache_ranks_by_health_and_rtt() {
        let cache = ProxyIpPoolCache::default();
        assert!(cache.is_stale(60));
        let e1 = ProxyPoolEntry {
            host: "198.51.100.1".to_string(),
            port: 443,
        };
        let e2 = ProxyPoolEntry {
            host: "198.51.100.2".to_string(),
            port: 443,
        };
        let e3 = ProxyPoolEntry {
            host: "198.51.100.3".to_string(),
            port: 443,
        };
        cache.update(vec![e1.clone(), e2.clone(), e3.clone()]);
        assert!(!cache.is_stale(60));
        cache.record_outcome(&e1, Err(()));
        cache.record_outcome(&e2, Ok(180));
        cache.record_outcome(&e3, Ok(45));
        let ranked = cache.select_best_entries(3);
        assert_eq!(ranked[0].host, "198.51.100.3");
        assert_eq!(ranked[1].host, "198.51.100.2");
    }

    #[test]
    fn parse_subscription_uris_handles_plain_and_base64_and_rejects_private_ips() {
        use base64::Engine as _;
        let plain = "# comment\nsocks5://198.51.100.10:1080\nvless://01020304-0506-0708-090a-0b0c0d0e0f10@203.0.113.5:443?security=reality#n1\nhttp://127.0.0.1:8080\nsocks5://127.0.0.1:1080\n";
        let entries = parse_subscription_uris(plain, 16);
        assert_eq!(entries.len(), 2);
        assert!(entries[0].starts_with("socks5://198.51.100.10:1080"));
        assert!(entries[1].starts_with("vless://"));

        let b64 = base64::engine::general_purpose::STANDARD.encode(plain);
        let decoded_entries = parse_subscription_uris(&b64, 16);
        assert_eq!(decoded_entries.len(), 2);
    }
}
