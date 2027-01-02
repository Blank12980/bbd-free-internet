use bootfi_model::{NetworkGeneration, PolicyVersion};
use parking_lot::Mutex;
use std::collections::HashMap;

pub(super) const DEFAULT_MAX_DNS_CACHE_ENTRIES: usize = 2048;
pub(super) const DEFAULT_MAX_DNS_CACHE_BYTES: usize = 2 * 1024 * 1024;
pub const DEFAULT_DNS_STALE_TTL_MS: u64 = 60_000;

#[derive(Debug, Clone)]
pub(super) struct CacheEntry {
    pub(super) response: Vec<u8>,
    pub(super) expires_at_ms: u64,
    pub(super) approx_bytes: usize,
    pub(super) inserted_seq: u64,
}

/// Partition key isolating cached DNS records by network generation, policy version, node ID, and DNS config.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DnsCacheKey {
    pub net_gen: NetworkGeneration,
    pub policy_ver: PolicyVersion,
    pub node_id: String,
    pub dns_fingerprint: u64,
    pub qname: String,
    pub qtype: u16,
}

impl DnsCacheKey {
    pub fn new(
        net_gen: NetworkGeneration,
        policy_ver: PolicyVersion,
        qname: &str,
        qtype: u16,
    ) -> Self {
        Self::for_node(net_gen, policy_ver, "", qname, qtype)
    }

    pub fn for_node(
        net_gen: NetworkGeneration,
        policy_ver: PolicyVersion,
        node_id: &str,
        qname: &str,
        qtype: u16,
    ) -> Self {
        Self::for_node_and_dns(net_gen, policy_ver, node_id, 0, qname, qtype)
    }

    pub fn for_node_and_dns(
        net_gen: NetworkGeneration,
        policy_ver: PolicyVersion,
        node_id: &str,
        dns_fingerprint: u64,
        qname: &str,
        qtype: u16,
    ) -> Self {
        Self {
            net_gen,
            policy_ver,
            node_id: node_id.to_string(),
            dns_fingerprint,
            qname: qname.to_ascii_lowercase(),
            qtype,
        }
    }
}

#[derive(Debug)]
pub(super) struct DnsCacheState {
    pub(super) entries: HashMap<DnsCacheKey, CacheEntry>,
    pub(super) total_bytes: usize,
    pub(super) next_seq: u64,
}

impl Default for DnsCacheState {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            total_bytes: 0,
            next_seq: 1,
        }
    }
}

/// Hard-bounded network-, policy-, and DNS-config-partitioned response cache (`B06`, `B15`).
#[derive(Debug)]
pub struct IsolatedDnsCache {
    max_entries: usize,
    max_bytes: usize,
    state: Mutex<DnsCacheState>,
}

impl Default for IsolatedDnsCache {
    fn default() -> Self {
        Self::with_limits(DEFAULT_MAX_DNS_CACHE_ENTRIES, DEFAULT_MAX_DNS_CACHE_BYTES)
    }
}

impl IsolatedDnsCache {
    pub fn with_limits(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            max_bytes: max_bytes.max(128),
            state: Mutex::new(DnsCacheState::default()),
        }
    }

    pub fn len(&self) -> usize {
        self.state.lock().entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.state.lock().entries.is_empty()
    }

    pub fn total_bytes(&self) -> usize {
        self.state.lock().total_bytes
    }

    pub fn get(&self, key: &DnsCacheKey, now_ms: u64, query_id: u16) -> Option<Vec<u8>> {
        let mut guard = self.state.lock();
        let expired = guard
            .entries
            .get(key)
            .is_some_and(|e| now_ms >= e.expires_at_ms);
        if expired {
            if let Some(removed) = guard.entries.remove(key) {
                guard.total_bytes = guard.total_bytes.saturating_sub(removed.approx_bytes);
            }
            return None;
        }
        let entry = guard.entries.get(key)?;
        let mut out = entry.response.clone();
        if out.len() >= 2 {
            out[0..2].copy_from_slice(&query_id.to_be_bytes());
        }
        Some(out)
    }

    /// Looks up a cached response, optionally returning a recently expired entry (`is_stale = true`)
    /// up to `max_stale_ms` past expiration for stale-while-revalidate serving. Entries inserted with
    /// `ttl_secs == 0` are never stored and therefore never returned.
    pub fn get_with_stale(
        &self,
        key: &DnsCacheKey,
        now_ms: u64,
        query_id: u16,
        max_stale_ms: u64,
    ) -> Option<(Vec<u8>, bool)> {
        let mut guard = self.state.lock();
        let (is_stale, too_stale) = {
            let entry = guard.entries.get(key)?;
            let stale = now_ms >= entry.expires_at_ms;
            let too_old = now_ms >= entry.expires_at_ms.saturating_add(max_stale_ms);
            (stale, too_old)
        };
        if too_stale {
            if let Some(removed) = guard.entries.remove(key) {
                guard.total_bytes = guard.total_bytes.saturating_sub(removed.approx_bytes);
            }
            return None;
        }
        let entry = guard.entries.get(key)?;
        let mut out = entry.response.clone();
        if out.len() >= 2 {
            out[0..2].copy_from_slice(&query_id.to_be_bytes());
        }
        Some((out, is_stale))
    }

    pub fn insert(&self, key: DnsCacheKey, response: Vec<u8>, ttl_secs: u32, now_ms: u64) {
        // B06: Never cache zero-TTL records, and never extend expiration via reads.
        if ttl_secs == 0 {
            return;
        }
        let entry_bytes = response
            .len()
            .saturating_add(key.qname.len())
            .saturating_add(key.node_id.len())
            .saturating_add(64);
        if entry_bytes > self.max_bytes {
            return;
        }

        let mut guard = self.state.lock();
        if let Some(prev) = guard.entries.remove(&key) {
            guard.total_bytes = guard.total_bytes.saturating_sub(prev.approx_bytes);
        }

        // Purge entries well past stale-while-revalidate window first.
        let mut removed_bytes = 0usize;
        guard.entries.retain(|_, v| {
            if now_ms < v.expires_at_ms.saturating_add(DEFAULT_DNS_STALE_TTL_MS) {
                true
            } else {
                removed_bytes = removed_bytes.saturating_add(v.approx_bytes);
                false
            }
        });
        guard.total_bytes = guard.total_bytes.saturating_sub(removed_bytes);

        // Enforce hard entry and byte bounds even if all remaining entries are still fresh.
        while guard.entries.len() >= self.max_entries
            || guard.total_bytes.saturating_add(entry_bytes) > self.max_bytes
        {
            let oldest_key = guard
                .entries
                .iter()
                .min_by_key(|(_, v)| v.inserted_seq)
                .map(|(k, _)| k.clone());
            let Some(k_evict) = oldest_key else {
                break;
            };
            if let Some(evicted) = guard.entries.remove(&k_evict) {
                guard.total_bytes = guard.total_bytes.saturating_sub(evicted.approx_bytes);
            }
        }

        let ttl_ms = u64::from(ttl_secs.min(3600)) * 1000;
        let seq = guard.next_seq;
        guard.next_seq = guard.next_seq.saturating_add(1);
        guard.total_bytes = guard.total_bytes.saturating_add(entry_bytes);
        guard.entries.insert(
            key,
            CacheEntry {
                response,
                expires_at_ms: now_ms.saturating_add(ttl_ms),
                approx_bytes: entry_bytes,
                inserted_seq: seq,
            },
        );
    }

    pub fn clear(&self) {
        let mut guard = self.state.lock();
        guard.entries.clear();
        guard.total_bytes = 0;
    }
}
