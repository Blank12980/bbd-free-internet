use parking_lot::Mutex;
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::time::Duration;

use super::strategy::*;

#[derive(Debug)]
pub(super) struct StrategyHistory {
    pub(super) primary: usize,
    pub(super) reserve: Option<usize>,
    pub(super) confirmed: bool,
}

#[derive(Debug, Clone, Copy, Default)]
pub(super) struct FamilyArmStats {
    pub(super) attempts: u32,
    pub(super) successes: u32,
}

/// Bounded local parameter mutations for adaptive desync retry loops (respects `HandshakePacer`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MutatedDesyncParams {
    pub split_offset: usize,
    pub split_delay_ms: u64,
    pub micro_record_bytes: usize,
}

/// Deterministic bounded mutator varying split offset, inter-segment delay, and micro-record size.
#[derive(Debug, Default)]
pub struct LocalDesyncMutator {
    step: Mutex<u32>,
}

impl LocalDesyncMutator {
    /// Returns the next bounded mutation tuple and the `HandshakePacer` wait required for `host`.
    pub fn next_mutation(
        &self,
        host: &str,
        pacer: &HandshakePacer,
        now: std::time::Instant,
    ) -> (MutatedDesyncParams, Duration) {
        let mut s = self.step.lock();
        let idx = *s;
        *s = s.wrapping_add(1);
        drop(s);

        let params = MutatedDesyncParams {
            split_offset: 1 + (idx as usize % 6),
            split_delay_ms: 4 + ((idx as u64 * 5) % 25),
            micro_record_bytes: 6 + ((idx as usize * 3) % 19),
        };
        let wait = pacer.register_and_delay(host, now);
        (params, wait)
    }
}

/// Remembers working `AUTO_CHAIN` strategy indices per `(network_generation, sni_or_category)`,
/// `(network_generation, destination_ip)`, and global `(network_generation)` fallback.
#[derive(Debug, Default)]
pub struct DesyncStrategyCache {
    sni_winners: Mutex<HashMap<(u64, bool, String), StrategyHistory>>,
    winners: Mutex<HashMap<(u64, IpAddr), usize>>,
    net_winners: Mutex<HashMap<u64, usize>>,
    explicit_fallbacks: Mutex<HashMap<(u64, String), Option<DesyncStrategy>>>,
    family_failures: Mutex<HashMap<(u64, StrategyFamily), u32>>,
    family_arms: Mutex<HashMap<(u64, StrategyFamily), FamilyArmStats>>,
    pacer: HandshakePacer,
}

pub(super) fn normalize_cache_key(key: &str) -> Option<String> {
    let norm = key.trim().trim_end_matches('.').to_ascii_lowercase();
    (!norm.is_empty()).then_some(norm)
}

impl DesyncStrategyCache {
    pub fn preferred(&self, net_gen: u64, ip: IpAddr) -> usize {
        self.preferred_for_flow(net_gen, ip, None)
    }

    pub fn preferred_for_flow(&self, net_gen: u64, ip: IpAddr, sni_key: Option<&str>) -> usize {
        self.preferred_for_flow_filtered(net_gen, ip, sni_key, true)
    }

    pub fn preferred_for_flow_filtered(
        &self,
        net_gen: u64,
        ip: IpAddr,
        sni_key: Option<&str>,
        allow_tls_record_split: bool,
    ) -> usize {
        let first_eligible = |start: usize| -> usize {
            if allow_tls_record_split {
                return start % AUTO_CHAIN.len();
            }
            for step in 0..AUTO_CHAIN.len() {
                let idx = (start + step) % AUTO_CHAIN.len();
                if !strategy_uses_tls_record_split(AUTO_CHAIN[idx]) {
                    return idx;
                }
            }
            0
        };
        if let Some(key) = sni_key.and_then(normalize_cache_key) {
            let start = self
                .sni_winners
                .lock()
                .get(&(net_gen, ip.is_ipv6(), key))
                .map_or(0, |history| history.primary);
            return first_eligible(start);
        }
        if let Some(idx) = self.winners.lock().get(&(net_gen, ip)).copied() {
            return first_eligible(idx);
        }
        let start = self.net_winners.lock().get(&net_gen).copied().unwrap_or(0);
        first_eligible(start)
    }

    pub fn reserve_for_flow(&self, net_gen: u64, ip: IpAddr, sni: Option<&str>) -> Option<usize> {
        let key = sni.and_then(normalize_cache_key)?;
        self.sni_winners
            .lock()
            .get(&(net_gen, ip.is_ipv6(), key))?
            .reserve
    }

    pub fn record_success(&self, net_gen: u64, ip: IpAddr, idx: usize) {
        self.record_success_for_flow(net_gen, ip, None, idx);
    }

    pub fn record_success_for_flow(
        &self,
        net_gen: u64,
        ip: IpAddr,
        sni_key: Option<&str>,
        idx: usize,
    ) {
        let wrapped = idx % AUTO_CHAIN.len();
        if let Some(key) = sni_key.and_then(normalize_cache_key) {
            let mut sni_guard = self.sni_winners.lock();
            if sni_guard.len() >= 1024 {
                sni_guard.clear();
            }
            let id = (net_gen, ip.is_ipv6(), key);
            let previous = sni_guard.get(&id);
            let reserve = previous.and_then(|history| {
                if history.confirmed && history.primary != wrapped {
                    Some(history.primary)
                } else {
                    history.reserve.filter(|idx| *idx != wrapped)
                }
            });
            sni_guard.insert(
                id,
                StrategyHistory {
                    primary: wrapped,
                    reserve,
                    confirmed: true,
                },
            );
            return;
        }
        {
            let mut guard = self.winners.lock();
            if guard.len() >= 1024 {
                guard.clear();
            }
            guard.insert((net_gen, ip), wrapped);
        }
        {
            let mut net_guard = self.net_winners.lock();
            if net_guard.len() >= 64 {
                net_guard.clear();
            }
            net_guard.insert(net_gen, wrapped);
        }
    }

    pub fn advance(&self, net_gen: u64, ip: IpAddr, failed_idx: usize) -> usize {
        self.advance_for_flow(net_gen, ip, None, failed_idx)
    }

    pub fn advance_for_flow(
        &self,
        net_gen: u64,
        ip: IpAddr,
        sni_key: Option<&str>,
        failed_idx: usize,
    ) -> usize {
        self.advance_for_flow_filtered(net_gen, ip, sni_key, failed_idx, true)
    }

    pub fn advance_for_flow_filtered(
        &self,
        net_gen: u64,
        ip: IpAddr,
        sni_key: Option<&str>,
        failed_idx: usize,
        allow_tls_record_split: bool,
    ) -> usize {
        let mut next = (failed_idx + 1) % AUTO_CHAIN.len();
        if !allow_tls_record_split {
            for step in 1..=AUTO_CHAIN.len() {
                let cand = (failed_idx + step) % AUTO_CHAIN.len();
                if !strategy_uses_tls_record_split(AUTO_CHAIN[cand]) {
                    next = cand;
                    break;
                }
            }
        }
        let is_eligible =
            |idx: usize| allow_tls_record_split || !strategy_uses_tls_record_split(AUTO_CHAIN[idx]);
        if let Some(key) = sni_key.and_then(normalize_cache_key) {
            let mut sni_guard = self.sni_winners.lock();
            if sni_guard.len() >= 1024 {
                sni_guard.clear();
            }
            let id = (net_gen, ip.is_ipv6(), key);
            if let Some(history) = sni_guard.get_mut(&id) {
                if history.primary == failed_idx || !is_eligible(history.primary) {
                    let reserve = history
                        .reserve
                        .take()
                        .filter(|&r| r != failed_idx && is_eligible(r));
                    history.primary = reserve.unwrap_or(next);
                    history.confirmed = reserve.is_some();
                } else if history.reserve == Some(failed_idx) {
                    history.reserve = None;
                }
                return history.primary;
            }
            sni_guard.insert(
                id,
                StrategyHistory {
                    primary: next,
                    reserve: None,
                    confirmed: false,
                },
            );
            return next;
        }
        let mut guard = self.winners.lock();
        if guard.len() >= 1024 {
            guard.clear();
        }
        guard.insert((net_gen, ip), next);
        next
    }

    pub fn explicit_fallback(&self, net_gen: u64, key: &str) -> Option<Option<DesyncStrategy>> {
        if key.is_empty() {
            return None;
        }
        self.explicit_fallbacks
            .lock()
            .get(&(net_gen, key.to_string()))
            .copied()
    }

    pub fn record_explicit_fallback(&self, net_gen: u64, key: &str, strat: Option<DesyncStrategy>) {
        if key.is_empty() {
            return;
        }
        let mut guard = self.explicit_fallbacks.lock();
        if guard.len() >= 1024 {
            guard.clear();
        }
        guard.insert((net_gen, key.to_string()), strat);
    }

    pub fn clear_explicit_fallback(&self, net_gen: u64, key: &str) {
        if key.is_empty() {
            return;
        }
        self.explicit_fallbacks
            .lock()
            .remove(&(net_gen, key.to_string()));
    }

    pub fn pace_handshake(&self, host: &str, now: std::time::Instant) -> Duration {
        self.pacer.register_and_delay(host, now)
    }

    /// Records a failure against a strategy family for the given network generation so adaptive
    /// search prioritizes distinct, unfailed evasion families first.
    pub fn record_family_failure(&self, net_gen: u64, strategy: DesyncStrategy) {
        let fam = strategy_family(strategy);
        {
            let mut guard = self.family_failures.lock();
            if guard.len() >= 128 {
                guard.clear();
            }
            let cnt = guard.entry((net_gen, fam)).or_insert(0);
            *cnt = cnt.saturating_add(1);
        }
        {
            let mut arms = self.family_arms.lock();
            if arms.len() >= 128 {
                arms.clear();
            }
            let st = arms.entry((net_gen, fam)).or_default();
            st.attempts = st.attempts.saturating_add(1);
        }
    }

    /// Resets failure counts for a winning strategy family on this network generation.
    pub fn record_family_success(&self, net_gen: u64, strategy: DesyncStrategy) {
        let fam = strategy_family(strategy);
        self.family_failures.lock().remove(&(net_gen, fam));
        let mut arms = self.family_arms.lock();
        if arms.len() >= 128 {
            arms.clear();
        }
        let st = arms.entry((net_gen, fam)).or_default();
        st.attempts = st.attempts.saturating_add(1);
        st.successes = st.successes.saturating_add(1);
    }

    /// Computes the UCB1 multi-armed bandit score for the family of `strategy` on `net_gen`.
    /// Untried families return `f64::INFINITY` so exploration covers every family first.
    pub fn ucb1_family_score(&self, net_gen: u64, strategy: DesyncStrategy) -> f64 {
        let arms = self.family_arms.lock();
        let fam = strategy_family(strategy);
        let Some(st) = arms.get(&(net_gen, fam)) else {
            return f64::INFINITY;
        };
        if st.attempts == 0 {
            return f64::INFINITY;
        }
        let total: u64 = arms
            .iter()
            .filter(|((ng, _), _)| *ng == net_gen)
            .map(|(_, s)| u64::from(s.attempts))
            .sum();
        let mean = f64::from(st.successes) / f64::from(st.attempts);
        let explore = ((2.0 * (total.max(1) as f64).ln()) / f64::from(st.attempts)).sqrt();
        mean + explore
    }

    /// Ranks candidate strategies descending by UCB1 family score, preserving original order on ties.
    pub fn ucb1_rank_families(
        &self,
        net_gen: u64,
        candidates: &[DesyncStrategy],
    ) -> Vec<DesyncStrategy> {
        let mut scored: Vec<(f64, usize, DesyncStrategy)> = candidates
            .iter()
            .copied()
            .enumerate()
            .map(|(i, s)| (self.ucb1_family_score(net_gen, s), i, s))
            .collect();
        scored.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        scored.into_iter().map(|(_, _, s)| s).collect()
    }

    /// Returns a snapshot of failure counts by family for the given network generation.
    pub fn family_failure_score(&self, net_gen: u64, strategy: DesyncStrategy) -> u32 {
        self.family_failures
            .lock()
            .get(&(net_gen, strategy_family(strategy)))
            .copied()
            .unwrap_or(0)
    }

    pub fn clear(&self) {
        self.sni_winners.lock().clear();
        self.winners.lock().clear();
        self.net_winners.lock().clear();
        self.explicit_fallbacks.lock().clear();
        self.family_failures.lock().clear();
        self.family_arms.lock().clear();
        self.pacer.clear();
    }
}

/// Per-SNI TLS handshake burst pacer to avoid triggering stateful DPI rapid-handshake
/// freezes (>3 TLS attempts to the same SNI inside 400 ms -> 120 s silent drop).
///
/// Bounded to 256 host keys; returns `Duration::ZERO` on healthy single handshakes.
#[derive(Debug, Default)]
pub struct HandshakePacer {
    recent: Mutex<HashMap<String, VecDeque<std::time::Instant>>>,
}

impl HandshakePacer {
    const WINDOW: Duration = Duration::from_millis(400);
    const MIN_SPACING: Duration = Duration::from_millis(410);
    const BURST_TRIGGER_COUNT: usize = 2;
    const MAX_KEYS: usize = 256;

    /// Records a handshake attempt for `host` and returns the wait duration needed to stay
    /// below the rapid-burst threshold.
    pub fn register_and_delay(&self, host: &str, now: std::time::Instant) -> Duration {
        let key = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if key.is_empty() {
            return Duration::ZERO;
        }
        let mut guard = self.recent.lock();
        if guard.len() >= Self::MAX_KEYS && !guard.contains_key(&key) {
            guard.clear();
        }
        let queue = guard.entry(key).or_default();
        while queue
            .front()
            .is_some_and(|&ts| now.saturating_duration_since(ts) > Self::WINDOW)
        {
            queue.pop_front();
        }
        let delay = if queue.len() >= Self::BURST_TRIGGER_COUNT {
            queue
                .back()
                .map(|&last| (last + Self::MIN_SPACING).saturating_duration_since(now))
                .unwrap_or(Duration::ZERO)
        } else {
            Duration::ZERO
        };
        queue.push_back(now + delay);
        while queue.len() > 8 {
            queue.pop_front();
        }
        delay
    }

    /// Clears all tracked pacing history (e.g., on network generation change).
    pub fn clear(&self) {
        self.recent.lock().clear();
    }
}
