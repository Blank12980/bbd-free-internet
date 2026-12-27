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
    connect_wss_tcp_relay_with_options, BoxedAsyncStream, RelayConnectMeta, WssTcpTunnelStream,
};
use crate::xhttp::parse_xhttp_relay_url;
use bootfi_model::{
    is_private_or_lan_ip, LocalCompatProfile, ProxyPoolConfig, ProxyPoolKind, WssRelayConfig,
};
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use super::parser_fetch::*;

/// Per-entry health metrics tracked inside `ProxyIpPoolCache`.
#[derive(Debug, Clone, Default)]
pub(super) struct EntryHealth {
    pub(super) rtt_ms: Option<u32>,
    pub(super) consecutive_failures: u32,
    pub(super) cooldown_until: Option<Instant>,
}

/// Thread-safe rotating cache of fetched proxy/edge entries with per-entry health ranking.
#[derive(Debug, Default)]
pub(super) struct ProxyPoolCacheInner {
    pub(super) items: Vec<(ProxyPoolEntry, EntryHealth)>,
    pub(super) cursor: usize,
    pub(super) fetched_at: Option<Instant>,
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
                let ip = if let Ok(ip) = e.host.parse::<IpAddr>() {
                    ip
                } else {
                    match crate::wss_relay::resolve_public_host_protected(
                        &e.host,
                        e.port,
                        true,
                        probe_timeout,
                        prot.as_ref(),
                    )
                    .await
                    {
                        Ok(addrs) => match addrs.into_iter().next() {
                            Some(sa) => sa.ip(),
                            None => return None,
                        },
                        Err(_) => return None,
                    }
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
pub(super) async fn connect_proxy_pool_entries_with_options(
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
                // For EdgeTunnel, `entry` is the exit `?proxyip=`, not the Cloudflare edge.
                let edge = edge_override;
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
                    Ok(_) => continue,
                    Err(_) => {
                        match crate::wss_relay::resolve_public_host_protected(
                            &entry.host,
                            entry.port,
                            cfg.allow_ipv6,
                            timeout,
                            protector.as_ref(),
                        )
                        .await
                        {
                            Ok(addrs) => match addrs.into_iter().next() {
                                Some(sa) => sa,
                                None => continue,
                            },
                            Err(e) => {
                                last_err = e;
                                continue;
                            }
                        }
                    }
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
