use crate::error::TransportError;
use crate::socket::{connect_tcp_protected_with_opts, SharedProtector};
use bootfi_model::is_private_or_lan_ip;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::task::JoinSet;

use super::prefix::*;

#[derive(Default)]
pub(super) struct WaVipCacheInner {
    pub(super) net_gen: u64,
    pub(super) prefix_to_ip: HashMap<WaPrefixKey, (IpAddr, Instant)>,
    pub(super) pool: Option<(u64, Instant, Vec<IpAddr>)>,
}

impl std::fmt::Debug for WaVipCacheInner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WaVipCacheInner")
            .field("net_gen", &self.net_gen)
            .field("prefix_entries", &self.prefix_to_ip.len())
            .finish()
    }
}

/// Thread-safe, network-generation-scoped cache mapping blackholed Meta WhatsApp VIP prefixes
/// (`/16` IPv4 or `/48` IPv6) to reachable `mmx-ds.cdn.whatsapp.net` edge IPs.
#[derive(Debug, Default)]
pub struct WhatsappVipFallbackCache {
    pub(super) inner: Mutex<WaVipCacheInner>,
}

impl WhatsappVipFallbackCache {
    pub(super) fn sync_gen(inner: &mut WaVipCacheInner, net_gen: u64) -> bool {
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

    /// Returns a freshly cached reachable WhatsApp VIP for `blocked_ip`'s prefix in `net_gen`, if any.
    pub fn cached_ip(&self, net_gen: u64, blocked_ip: IpAddr) -> Option<IpAddr> {
        let mut inner = self.inner.lock();
        if !Self::sync_gen(&mut inner, net_gen) {
            return None;
        }
        let key = wa_prefix_key(blocked_ip);
        let (ip, recorded_at) = *inner.prefix_to_ip.get(&key)?;
        if recorded_at.elapsed() > PREFIX_CACHE_TTL {
            inner.prefix_to_ip.remove(&key);
            return None;
        }
        Some(ip)
    }

    /// Records a working WhatsApp VIP for `blocked_ip`'s prefix within `net_gen`.
    pub fn record_working_ip(&self, net_gen: u64, blocked_ip: IpAddr, vip_ip: IpAddr) {
        if is_private_or_lan_ip(vip_ip) || is_same_whatsapp_blocked_prefix(blocked_ip, vip_ip) {
            return;
        }
        let mut inner = self.inner.lock();
        if !Self::sync_gen(&mut inner, net_gen) {
            return;
        }
        let key = wa_prefix_key(blocked_ip);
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
        inner.prefix_to_ip.insert(key, (vip_ip, Instant::now()));
    }

    /// Evicts `vip_ip` from both prefix cache and candidate pool after a connection failure.
    pub fn invalidate_vip_ip(&self, net_gen: u64, vip_ip: IpAddr) {
        let mut inner = self.inner.lock();
        if !Self::sync_gen(&mut inner, net_gen) {
            return;
        }
        inner.prefix_to_ip.retain(|_, (ip, _)| *ip != vip_ip);
        if let Some((_, _, ref mut pool)) = inner.pool {
            pool.retain(|ip| *ip != vip_ip);
        }
    }

    pub(super) async fn resolve_pool_cached(
        &self,
        net_gen: u64,
        timeout: Duration,
        protector: &SharedProtector,
    ) -> Vec<IpAddr> {
        {
            let mut inner = self.inner.lock();
            if !Self::sync_gen(&mut inner, net_gen) {
                return STATIC_WA_MMX_FALLBACK_IPS.to_vec();
            }
            if let Some((gen, fetched_at, ref pool)) = inner.pool {
                if gen == net_gen && fetched_at.elapsed() <= POOL_CACHE_TTL && !pool.is_empty() {
                    return pool.clone();
                }
            }
        }

        let resolved = resolve_whatsapp_vip_pool(&[], timeout, protector).await;
        if !resolved.is_empty() {
            let mut inner = self.inner.lock();
            if inner.net_gen == net_gen {
                inner.pool = Some((net_gen, Instant::now(), resolved.clone()));
            }
        }
        resolved
    }

    /// Connects to a cached or freshly discovered reachable WhatsApp VIP avoiding `blocked_ip`'s prefix.
    #[allow(clippy::too_many_arguments)]
    pub async fn resolve_and_connect(
        &self,
        net_gen: u64,
        blocked_ip: IpAddr,
        port: u16,
        timeout: Duration,
        protector: SharedProtector,
        tcp_mss: Option<u16>,
        tcp_window_clamp: Option<u32>,
    ) -> Result<(TcpStream, IpAddr), TransportError> {
        self.resolve_and_connect_with_family(
            net_gen,
            blocked_ip,
            port,
            true,
            timeout,
            protector,
            tcp_mss,
            tcp_window_clamp,
        )
        .await
    }

    /// Connects to a cached or freshly discovered reachable WhatsApp VIP honoring `allow_ipv6`.
    #[allow(clippy::too_many_arguments)]
    pub async fn resolve_and_connect_with_family(
        &self,
        net_gen: u64,
        blocked_ip: IpAddr,
        port: u16,
        allow_ipv6: bool,
        timeout: Duration,
        protector: SharedProtector,
        tcp_mss: Option<u16>,
        tcp_window_clamp: Option<u32>,
    ) -> Result<(TcpStream, IpAddr), TransportError> {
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
                    Err(_) => self.invalidate_vip_ip(net_gen, cached),
                }
            }
        }

        let pool = self
            .resolve_pool_cached(net_gen, timeout, &protector)
            .await
            .into_iter()
            .filter(|ip| allow_ipv6 || ip.is_ipv4())
            .collect();
        let candidates = prioritize_distinct_prefix_ips(pool, &[blocked_ip], 4);
        if candidates.is_empty() {
            return Err(TransportError::Protocol(
                "No alternate WhatsApp VIP candidates available".to_string(),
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
            TransportError::Protocol("All WhatsApp VIP fallback attempts failed".to_string())
        }))
    }
}
