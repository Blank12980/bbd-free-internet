use crate::ip_parse::{try_build_ipv4_udp_packet, try_build_ipv6_udp_packet};
use bootfi_model::{DnsConfig, NetworkGeneration, NodeId, PolicyVersion, TransportProto};
use bootfi_policy::{normalize_domain, PolicyDecision};
use bootfi_transport::{extract_dns_answers, TransportError};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use super::types::*;

pub(super) const WG_DNS_NAT_MAX_ENTRIES: usize = 2048;

pub(super) type WgDnsNatMap = Arc<Mutex<HashMap<(NodeId, IpAddr, u16), WgDnsNatEntry>>>;

pub(super) fn rewrite_wg_dns_reply_packet(
    wg_dns_nat: &WgDnsNatMap,
    node_id: &str,
    now_ms: u64,
    parsed: &crate::ip_parse::ParsedIpPacket,
    packet: &[u8],
) -> Option<Vec<u8>> {
    let mut nat = wg_dns_nat.lock();
    nat.retain(|_, v| now_ms.saturating_sub(v.created_ms) < WG_DNS_NAT_TTL_MS);
    let entry = nat
        .get(&(node_id.to_string(), parsed.dst_ip, parsed.dst_port))
        .cloned()?;
    drop(nat);
    if entry.node_id != node_id || entry.target_dns_ip != parsed.src_ip {
        return None;
    }
    let payload = &packet[parsed.payload_offset..parsed.total_len];
    match (
        SocketAddr::new(entry.orig_dns_ip, entry.orig_dns_port),
        SocketAddr::new(entry.orig_client_ip, parsed.dst_port),
    ) {
        (SocketAddr::V4(s), SocketAddr::V4(d)) => try_build_ipv4_udp_packet(s, d, payload),
        (SocketAddr::V6(s), SocketAddr::V6(d)) => try_build_ipv6_udp_packet(s, d, payload),
        _ => None,
    }
}

pub(super) const DOMAIN_IP_CACHE_CAP: usize = 4096;

#[derive(Default)]
pub(super) struct DomainIpCache {
    pub(super) entries: Mutex<HashMap<IpAddr, (String, u64)>>,
}

impl DomainIpCache {
    pub(super) fn insert_answers(&self, domain: &str, dns_resp: &[u8], now_ms: u64) {
        let Some((ips, ttl_secs)) = extract_dns_answers(dns_resp) else {
            return;
        };
        if ips.is_empty() {
            return;
        }
        let norm = normalize_domain(domain);
        if norm.is_empty() {
            return;
        }
        let ttl_ms = u64::from(ttl_secs).min(600).saturating_mul(1000);
        let exp_ms = now_ms.saturating_add(ttl_ms);
        let mut map = self.entries.lock();
        if map.len() >= DOMAIN_IP_CACHE_CAP {
            map.retain(|_, (_, exp)| *exp > now_ms);
            if map.len() >= DOMAIN_IP_CACHE_CAP {
                let drop_keys: Vec<IpAddr> =
                    map.keys().take(DOMAIN_IP_CACHE_CAP / 4).copied().collect();
                for k in drop_keys {
                    map.remove(&k);
                }
            }
        }
        for ip in ips {
            map.insert(ip, (norm.clone(), exp_ms));
        }
    }

    pub(super) fn insert_single(&self, ip: IpAddr, domain: &str, ttl_secs: u32, now_ms: u64) {
        let norm = normalize_domain(domain);
        if norm.is_empty() {
            return;
        }
        let exp_ms = now_ms.saturating_add(u64::from(ttl_secs.min(600)).saturating_mul(1000));
        let mut map = self.entries.lock();
        if map.len() >= DOMAIN_IP_CACHE_CAP {
            map.retain(|_, (_, exp)| *exp > now_ms);
            if map.len() >= DOMAIN_IP_CACHE_CAP {
                let drop_keys: Vec<IpAddr> =
                    map.keys().take(DOMAIN_IP_CACHE_CAP / 4).copied().collect();
                for k in drop_keys {
                    map.remove(&k);
                }
            }
        }
        map.insert(ip, (norm, exp_ms));
    }

    pub(super) fn lookup(&self, ip: IpAddr, now_ms: u64) -> Option<String> {
        let map = self.entries.lock();
        map.get(&ip)
            .and_then(|(domain, exp)| (*exp > now_ms).then(|| domain.clone()))
    }

    pub(super) fn clear(&self) {
        self.entries.lock().clear();
    }
}

pub(super) const POLICY_HOOK_CACHE_CAP: usize = 1024;
pub(super) const POLICY_HOOK_CACHE_TTL_MS: u64 = 5_000;

pub(super) type PolicyHookCacheKey = (
    String,
    Option<String>,
    IpAddr,
    u16,
    TransportProto,
    u64,
    u64,
);

pub(super) struct PolicyHookCacheEntry {
    pub(super) decision: PolicyDecision,
    pub(super) strategy_hint: Option<String>,
    pub(super) created_ms: u64,
}

#[derive(Clone)]
pub(super) enum DnsOverridePlan {
    None,
    ExplicitDns(Box<DnsConfig>),
}

pub(super) trait TransportErrExt {
    fn node_unavailable_stub() -> Self;
}

impl TransportErrExt for TransportError {
    fn node_unavailable_stub() -> Self {
        Self::Protocol("unable to resolve node/DNS endpoint".to_string())
    }
}

pub(super) fn parse_cidr_ip(raw: &str) -> Option<IpAddr> {
    if let Ok(net) = raw.trim().parse::<ipnet::IpNet>() {
        return Some(net.addr());
    }
    raw.trim().parse::<IpAddr>().ok()
}

pub(super) fn extract_http_host_header(buf: &[u8]) -> Option<String> {
    const METHODS: [&[u8]; 8] = [
        b"GET ",
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"DELETE ",
        b"OPTIONS ",
        b"PATCH ",
        b"CONNECT ",
    ];
    let head = &buf[..buf.len().min(2048)];
    if !METHODS.iter().any(|m| head.starts_with(m)) {
        return None;
    }
    let text = std::str::from_utf8(head).ok()?;
    for line in text.split("\r\n").skip(1) {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("host") {
                let val = v.trim();
                let host = if val.starts_with('[') {
                    val.split(']').next().unwrap_or(val).trim_start_matches('[')
                } else {
                    val.split(':').next().unwrap_or(val)
                };
                let clean = normalize_domain(host);
                if !clean.is_empty()
                    && clean.len() <= 253
                    && (clean.parse::<IpAddr>().is_ok()
                        || clean
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-'))
                {
                    return Some(clean);
                }
            }
        }
    }
    None
}

pub(super) fn parse_doh_url(url: &str) -> (&str, u16, &str) {
    let trimmed = if url.len() >= 8 && url[..8].eq_ignore_ascii_case("https://") {
        &url[8..]
    } else {
        url
    };
    let auth_end = trimmed.find(['/', '?', '#']).unwrap_or(trimmed.len());
    let authority = &trimmed[..auth_end];
    let path = if auth_end < trimmed.len() && trimmed.as_bytes()[auth_end] == b'/' {
        &trimmed[auth_end..]
    } else {
        "/dns-query"
    };
    if let Some(rest) = authority.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            let host = &rest[..end];
            let port = rest[end + 1..]
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .filter(|&p| p > 0)
                .unwrap_or(443);
            return (host, port, path);
        }
    }
    if let Some((host, port_str)) = authority.rsplit_once(':') {
        if !host.is_empty() && !host.contains(':') {
            if let Ok(port) = port_str.parse::<u16>() {
                if port > 0 {
                    return (host, port, path);
                }
            }
        }
    }
    (authority, 443, path)
}

#[derive(Debug, Clone)]
pub(super) struct CachedDohEndpoint {
    pub(super) net_gen: NetworkGeneration,
    pub(super) policy_ver: PolicyVersion,
    pub(super) node_id: String,
    pub(super) dns_fingerprint: u64,
    pub(super) addr: SocketAddr,
    pub(super) host: String,
    pub(super) path: String,
    pub(super) use_desync: bool,
    pub(super) is_backup: bool,
    pub(super) consecutive_failures: u8,
}

pub(super) const MAX_DOH_WINNER_ENTRIES: usize = 32;

#[derive(Debug, Default)]
pub(super) struct DohWinnerCache {
    pub(super) winners: Mutex<HashMap<(String, u64), CachedDohEndpoint>>,
}

impl DohWinnerCache {
    pub(super) fn get(
        &self,
        net_gen: NetworkGeneration,
        policy_ver: PolicyVersion,
        node_id: &str,
        dns_fingerprint: u64,
    ) -> Option<CachedDohEndpoint> {
        let guard = self.winners.lock();
        guard
            .get(&(node_id.to_string(), dns_fingerprint))
            .filter(|ep| ep.net_gen == net_gen && ep.policy_ver == policy_ver)
            .cloned()
    }

    pub(super) fn set(&self, mut ep: CachedDohEndpoint) {
        ep.consecutive_failures = 0;
        let mut guard = self.winners.lock();
        guard.retain(|_, existing| {
            existing.net_gen == ep.net_gen && existing.policy_ver == ep.policy_ver
        });
        let key = (ep.node_id.clone(), ep.dns_fingerprint);
        if guard.len() >= MAX_DOH_WINNER_ENTRIES && !guard.contains_key(&key) {
            if let Some(evict_key) = guard.keys().next().cloned() {
                guard.remove(&evict_key);
            }
        }
        guard.insert(key, ep);
    }

    pub(super) fn record_success(
        &self,
        net_gen: NetworkGeneration,
        policy_ver: PolicyVersion,
        node_id: &str,
        dns_fingerprint: u64,
        addr: SocketAddr,
    ) {
        let mut guard = self.winners.lock();
        if let Some(ep) = guard.get_mut(&(node_id.to_string(), dns_fingerprint)) {
            if ep.net_gen == net_gen && ep.policy_ver == policy_ver && ep.addr == addr {
                ep.consecutive_failures = 0;
            }
        }
    }

    pub(super) fn record_failure(
        &self,
        net_gen: NetworkGeneration,
        policy_ver: PolicyVersion,
        node_id: &str,
        dns_fingerprint: u64,
        addr: SocketAddr,
        immediate_evict: bool,
    ) {
        let key = (node_id.to_string(), dns_fingerprint);
        let mut guard = self.winners.lock();
        let evict = guard.get_mut(&key).is_some_and(|ep| {
            if ep.net_gen != net_gen || ep.policy_ver != policy_ver || ep.addr != addr {
                return false;
            }
            if immediate_evict {
                return true;
            }
            ep.consecutive_failures = ep.consecutive_failures.saturating_add(1);
            ep.consecutive_failures >= 2
        });
        if evict {
            guard.remove(&key);
        }
    }

    pub(super) fn clear(&self) {
        self.winners.lock().clear();
    }
}
