use parking_lot::Mutex;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Notify;

use super::scoring::{family_allowed_for_failure, ObservedFailureKind, StrategyScoreTable};
use super::strategy::*;

/// Hard sliding-window handshake budget per host (Stage 1.2 / net4people #546):
/// at most 10 TLS handshakes to a single host within 10 seconds.
pub const MAX_HANDSHAKES_PER_HOST_10S: usize = 10;
const HANDSHAKE_BUDGET_WINDOW: Duration = Duration::from_secs(10);

/// Maximum concurrent active strategy searchers per host before sibling flows wait on `Notify`.
const MAX_CONCURRENT_HOST_SEARCHERS: usize = 2;

/// Blind-search cap when sibling flows are waiting so at least 4 slots of the 10-per-10s budget
/// remain reserved for immediate reuse of the provisional winner once discovered.
const RESERVED_PARALLEL_SEARCH_CAP: usize = 6;

/// Minimum pacing gap between consecutive blind search handshakes to the same host so a fast-RST
/// probe cannot burn the entire 10/10s budget while a slower sibling probe awaits ServerHello.
const SEARCH_PROBE_MIN_GAP: Duration = Duration::from_millis(80);

/// Maximum wait duration for a follower connection awaiting a peer's discovery or budget slot.
const HOST_SEARCH_WAIT_CAP: Duration = Duration::from_secs(3);

/// Consecutive 12–40 KB record-boundary stalls without any 64 KB transfer needed to revoke a
/// provisional winner and escalate to targeted 64 KB AutoTune verification (Stage 1.1 Level 2).
const BOUNDARY_STALL_SUSPICION_THRESHOLD: u8 = 3;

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

struct PlanQuery<'a> {
    net_gen: u64,
    ip: IpAddr,
    norm_key: Option<&'a str>,
    category: Option<&'a str>,
    allow_tls_rec: bool,
    preferred_first: Option<DesyncStrategy>,
    slots: usize,
    skip_in_flight: bool,
}

#[derive(Default)]
struct HostStateView {
    host_winner: Option<usize>,
    host_reserve: Option<usize>,
    failed: HashMap<DesyncStrategy, u64>,
    in_flight: HashSet<DesyncStrategy>,
    excluded_alerts: HashSet<DesyncStrategy>,
    failure_kind: Option<ObservedFailureKind>,
}

/// Snapshot of Stage 5 local search quality metrics exposed in `DiagnosticSnapshot`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SearchBudgetSnapshot {
    pub false_success_truncated_count: u64,
    pub max_handshakes_per_host_10s: u32,
    pub revoked_winners_count: u64,
    pub last_first_working_answer_ms: Option<u32>,
}

/// Per-host shared search state keyed by `(net_gen, is_ipv6, normalized_host)`.
#[derive(Debug)]
struct HostSearchState {
    provisional: Option<usize>,
    confirmed: Option<usize>,
    reserve: Option<usize>,
    in_flight: HashSet<DesyncStrategy>,
    failed: HashMap<DesyncStrategy, u64>,
    excluded_alerts: HashSet<DesyncStrategy>,
    active_searchers: usize,
    waiting_flows: usize,
    last_search_at: Option<Instant>,
    recent_handshakes: VecDeque<Instant>,
    boundary_stall_streak: u8,
    ever_passed_64kb: bool,
    last_failure_kind: Option<ObservedFailureKind>,
    notify: Arc<Notify>,
}

impl Default for HostSearchState {
    fn default() -> Self {
        Self {
            provisional: None,
            confirmed: None,
            reserve: None,
            in_flight: HashSet::new(),
            failed: HashMap::new(),
            excluded_alerts: HashSet::new(),
            active_searchers: 0,
            waiting_flows: 0,
            last_search_at: None,
            recent_handshakes: VecDeque::new(),
            boundary_stall_streak: 0,
            ever_passed_64kb: false,
            last_failure_kind: None,
            notify: Arc::new(Notify::new()),
        }
    }
}

impl HostSearchState {
    fn prune_handshakes(&mut self, now: Instant) {
        while self
            .recent_handshakes
            .front()
            .is_some_and(|&ts| now.saturating_duration_since(ts) > HANDSHAKE_BUDGET_WINDOW)
        {
            self.recent_handshakes.pop_front();
        }
    }

    fn active_winner(&self) -> Option<usize> {
        self.confirmed.or(self.provisional)
    }
}

/// Parameters for confirming a winning strategy for a host (Stage 1.1 Success rule).
#[derive(Debug, Clone, Copy)]
pub struct ConfirmHostWinnerReq<'a> {
    pub net_gen: u64,
    pub ip: IpAddr,
    pub key: Option<&'a str>,
    pub category: Option<&'a str>,
    pub idx: usize,
    pub passed_64kb: bool,
    pub now_ms: u64,
}

/// Request parameters for atomically claiming the next strategy for a host while enforcing
/// Stage 1.2 leader/follower caps (`<= 2` active searchers) and `<= 10` handshakes per 10 s.
#[derive(Debug, Clone, Copy)]
pub struct HostClaimReq<'a> {
    pub net_gen: u64,
    pub ip: IpAddr,
    pub key: Option<&'a str>,
    pub category: Option<&'a str>,
    pub allow_tls_rec: bool,
    pub preferred_first: Option<DesyncStrategy>,
}

/// RAII guard for an in-flight strategy claim on a host.
/// Automatically releases `in_flight` and wakes waiting peers if the flow is cancelled or dropped
/// before explicitly finishing, preventing `ClientCancelled` from poisoning strategy history.
pub struct StrategyClaimGuard {
    cache: Arc<DesyncStrategyCache>,
    host_key: Option<(u64, bool, String)>,
    strategy: DesyncStrategy,
    idx: usize,
    released: bool,
}

impl StrategyClaimGuard {
    pub fn index(&self) -> usize {
        self.idx
    }

    pub fn strategy(&self) -> DesyncStrategy {
        self.strategy
    }

    /// Marks the attempt finished cleanly so `Drop` only releases the in-flight slot once.
    pub fn release(mut self) {
        self.release_inner();
    }

    fn release_inner(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        if let Some(ref key) = self.host_key {
            self.cache.release_in_flight(key, self.strategy);
        }
    }
}

impl Drop for StrategyClaimGuard {
    fn drop(&mut self) {
        self.release_inner();
    }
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
/// coordinates shared per-host search with a 10-handshakes/10s budget, tracks Stage 3.2 Bayesian
/// scores and Stage 4.1 measured hop TTLs & working whitelisted SNIs.
#[derive(Debug, Default)]
pub struct DesyncStrategyCache {
    sni_winners: Mutex<HashMap<(u64, bool, String), StrategyHistory>>,
    winners: Mutex<HashMap<(u64, IpAddr), usize>>,
    net_winners: Mutex<HashMap<u64, usize>>,
    explicit_fallbacks: Mutex<HashMap<(u64, String), Option<DesyncStrategy>>>,
    family_failures: Mutex<HashMap<(u64, StrategyFamily), u32>>,
    family_arms: Mutex<HashMap<(u64, StrategyFamily), FamilyArmStats>>,
    host_states: Mutex<HashMap<(u64, bool, String), HostSearchState>>,
    fail_seq: AtomicU64,
    score_table: Mutex<StrategyScoreTable>,
    /// Stage 4.1: Cached `(measured_hops, safe_fake_ttl)` per `(net_gen, ip_prefix_key)`.
    measured_ttls: Mutex<HashMap<(u64, String), (u8, u8)>>,
    /// Stage 4.1: Remembered working whitelisted SNI domain per `net_gen`.
    working_fake_sni: Mutex<HashMap<u64, String>>,
    /// Stage 5 local metrics.
    false_success_truncated_count: AtomicU64,
    max_handshakes_per_host_10s: AtomicU32,
    revoked_winners_count: AtomicU64,
    last_first_working_answer_ms: AtomicU32,
    pacer: HandshakePacer,
}

pub(super) fn normalize_cache_key(key: &str) -> Option<String> {
    let norm = key.trim().trim_end_matches('.').to_ascii_lowercase();
    (!norm.is_empty()).then_some(norm)
}

fn ip_prefix_key(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("v4:{}.{}.{}", o[0], o[1], o[2])
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            format!("v6:{:x}:{:x}:{:x}", s[0], s[1], s[2])
        }
    }
}

/// Extracts the parent registrable domain suffix for dynamic CDN subdomains
/// (e.g. `rr4---sn-a5mekn6z.googlevideo.com` -> `googlevideo.com`).
pub fn parent_domain_suffix(host: &str) -> Option<String> {
    let norm = normalize_cache_key(host)?;
    if norm.parse::<IpAddr>().is_ok() {
        return None;
    }
    let labels: Vec<&str> = norm.split('.').collect();
    if labels.len() < 3 {
        return None;
    }
    let last2 = format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]);
    let is_multi_sld = matches!(
        last2.as_str(),
        "co.uk" | "org.uk" | "com.au" | "co.jp" | "com.br" | "net.ru" | "org.ru" | "com.ru"
    );
    let take = if is_multi_sld && labels.len() >= 4 {
        3
    } else if is_multi_sld {
        return None;
    } else {
        2
    };
    Some(labels[labels.len() - take..].join("."))
}

impl DesyncStrategyCache {
    /// Returns a snapshot of Stage 5 search quality metrics.
    pub fn metrics_snapshot(&self) -> SearchBudgetSnapshot {
        let last_ms = self.last_first_working_answer_ms.load(Ordering::Relaxed);
        SearchBudgetSnapshot {
            false_success_truncated_count: self
                .false_success_truncated_count
                .load(Ordering::Relaxed),
            max_handshakes_per_host_10s: self.max_handshakes_per_host_10s.load(Ordering::Relaxed),
            revoked_winners_count: self.revoked_winners_count.load(Ordering::Relaxed),
            last_first_working_answer_ms: (last_ms > 0).then_some(last_ms),
        }
    }

    pub fn record_first_working_answer_ms(&self, ms: u32) {
        self.last_first_working_answer_ms
            .store(ms.max(1), Ordering::Relaxed);
    }

    pub fn import_persisted_stats(
        &self,
        persisted: &BTreeMap<String, [u32; 2]>,
        updated_at_ms: Option<u64>,
        now_ms: u64,
    ) {
        self.score_table
            .lock()
            .import_persisted_stats(persisted, updated_at_ms, now_ms);
    }

    pub fn import_provider_priors(&self, priors: &BTreeMap<String, [u32; 2]>) {
        self.score_table.lock().import_provider_priors(priors);
    }

    pub fn export_strategy_stats(&self) -> BTreeMap<String, [u32; 2]> {
        self.score_table.lock().export_stats()
    }

    pub fn record_bayesian_outcome(
        &self,
        kind: ObservedFailureKind,
        strategy: DesyncStrategy,
        succeeded: bool,
        now_ms: u64,
    ) {
        self.score_table
            .lock()
            .record_outcome(kind, strategy, succeeded, now_ms);
    }

    pub fn bayesian_strategy_score(
        &self,
        kind: ObservedFailureKind,
        strategy: DesyncStrategy,
    ) -> f64 {
        self.score_table.lock().strategy_score(kind, strategy)
    }

    pub fn bayesian_family_score(&self, kind: ObservedFailureKind, family: StrategyFamily) -> f64 {
        self.score_table.lock().family_score(kind, family)
    }

    /// Stage 4.1: Stores measured `(hops, safe_fake_ttl)` for an IP prefix on `net_gen`.
    pub fn record_measured_ttl(&self, net_gen: u64, ip: IpAddr, hops: u8, safe_fake_ttl: u8) {
        let mut g = self.measured_ttls.lock();
        if g.len() >= 512 {
            g.clear();
        }
        g.insert((net_gen, ip_prefix_key(ip)), (hops, safe_fake_ttl));
    }

    /// Stage 4.1: Retrieves cached `(hops, safe_fake_ttl)` for an IP prefix on `net_gen`.
    pub fn measured_ttl_for(&self, net_gen: u64, ip: IpAddr) -> Option<(u8, u8)> {
        self.measured_ttls
            .lock()
            .get(&(net_gen, ip_prefix_key(ip)))
            .copied()
    }

    /// Stage 4.1: Remembers a whitelisted SNI domain that worked for `FakeTtlWhitelist` on `net_gen`.
    pub fn record_working_fake_sni(&self, net_gen: u64, domain: &str) {
        if let Some(norm) = normalize_cache_key(domain) {
            let mut g = self.working_fake_sni.lock();
            if g.len() >= 64 {
                g.clear();
            }
            g.insert(net_gen, norm);
        }
    }

    pub fn working_fake_sni_for(&self, net_gen: u64) -> Option<String> {
        self.working_fake_sni.lock().get(&net_gen).cloned()
    }

    /// Enforces the Stage 1.2 per-host handshake budget (`<= 10` handshakes in 10 s) and
    /// leader/follower cap (`<= 2` active concurrent searchers when no winner is known yet).
    /// Returns `true` if a handshake slot was acquired (or a winner is already known and within
    /// budget), or `false` if the 3 s wait timed out while still over budget.
    pub async fn wait_for_host_handshake_slot(
        &self,
        net_gen: u64,
        v6: bool,
        key: Option<&str>,
    ) -> bool {
        let Some(norm) = key.and_then(normalize_cache_key) else {
            return true;
        };
        let host_key = (net_gen, v6, norm);
        let deadline = tokio::time::Instant::now() + HOST_SEARCH_WAIT_CAP;
        loop {
            let notify = {
                let mut map = self.host_states.lock();
                if map.len() >= 1024 && !map.contains_key(&host_key) {
                    map.clear();
                }
                let state = map.entry(host_key.clone()).or_default();
                let now = Instant::now();
                state.prune_handshakes(now);
                let has_winner = state.active_winner().is_some();
                let under_budget = state.recent_handshakes.len() < MAX_HANDSHAKES_PER_HOST_10S;
                let searcher_slot_free =
                    has_winner || state.active_searchers < MAX_CONCURRENT_HOST_SEARCHERS;
                if under_budget && searcher_slot_free {
                    state.recent_handshakes.push_back(now);
                    let count = state.recent_handshakes.len() as u32;
                    self.max_handshakes_per_host_10s
                        .fetch_max(count, Ordering::Relaxed);
                    return true;
                }
                Arc::clone(&state.notify)
            };
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                return false;
            }
            let _ =
                tokio::time::timeout(rem.min(Duration::from_millis(250)), notify.notified()).await;
        }
    }

    /// Returns the count of recorded handshakes to `key` in the last 10 seconds.
    pub fn recent_handshakes_10s(&self, net_gen: u64, v6: bool, key: Option<&str>) -> usize {
        let Some(norm) = key.and_then(normalize_cache_key) else {
            return 0;
        };
        let mut map = self.host_states.lock();
        let Some(state) = map.get_mut(&(net_gen, v6, norm)) else {
            return 0;
        };
        state.prune_handshakes(Instant::now());
        state.recent_handshakes.len()
    }

    /// Returns the current provisional or confirmed winner for this exact host, if any.
    pub fn host_winner_index(&self, net_gen: u64, v6: bool, key: Option<&str>) -> Option<usize> {
        let norm = key.and_then(normalize_cache_key)?;
        self.host_states
            .lock()
            .get(&(net_gen, v6, norm))
            .and_then(HostSearchState::active_winner)
    }

    fn release_in_flight(&self, host_key: &(u64, bool, String), strategy: DesyncStrategy) {
        let mut map = self.host_states.lock();
        if let Some(state) = map.get_mut(host_key) {
            if state.in_flight.remove(&strategy) {
                state.active_searchers = state.active_searchers.saturating_sub(1);
                state.notify.notify_waiters();
            }
        }
    }

    /// Atomically waits (up to 3 s on `Notify`) for both the 10-handshakes/10s host budget and
    /// the `<= 2` active-searchers leader/follower cap, then claims the next untried strategy
    /// with an RAII `StrategyClaimGuard`. Zero TOCTOU races across concurrent sibling flows.
    pub async fn wait_and_claim_next(
        self: &Arc<Self>,
        req: &HostClaimReq<'_>,
        tried: &[DesyncStrategy],
    ) -> Option<StrategyClaimGuard> {
        let v6 = req.ip.is_ipv6();
        let norm = req.key.and_then(normalize_cache_key);
        let Some(norm_str) = norm else {
            return self.claim_next_guarded(req, tried);
        };
        let host_key = (req.net_gen, v6, norm_str.clone());
        let deadline = tokio::time::Instant::now() + HOST_SEARCH_WAIT_CAP;
        let mut counted_as_waiter = false;
        let result = loop {
            let (notify_opt, wait_for) = {
                let mut map = self.host_states.lock();
                if map.len() >= 1024 && !map.contains_key(&host_key) {
                    map.clear();
                }
                let state = map.entry(host_key.clone()).or_default();
                let now = Instant::now();
                state.prune_handshakes(now);
                let has_winner = state.active_winner().is_some();
                let effective_cap = if has_winner || state.waiting_flows == 0 {
                    MAX_HANDSHAKES_PER_HOST_10S
                } else {
                    RESERVED_PARALLEL_SEARCH_CAP
                };
                let under_budget = state.recent_handshakes.len() < effective_cap;
                let searcher_slot_free =
                    has_winner || state.active_searchers < MAX_CONCURRENT_HOST_SEARCHERS;
                let pace_rem = if has_winner || state.recent_handshakes.len() < 2 {
                    Duration::ZERO
                } else {
                    state
                        .last_search_at
                        .map(|ts| {
                            SEARCH_PROBE_MIN_GAP.saturating_sub(now.saturating_duration_since(ts))
                        })
                        .unwrap_or(Duration::ZERO)
                };
                if under_budget && searcher_slot_free && pace_rem.is_zero() {
                    let plan = self.exhaustive_plan_from_state(
                        PlanQuery {
                            net_gen: req.net_gen,
                            ip: req.ip,
                            norm_key: Some(&norm_str),
                            category: req.category,
                            allow_tls_rec: req.allow_tls_rec,
                            preferred_first: req.preferred_first,
                            slots: AUTO_CHAIN.len(),
                            skip_in_flight: true,
                        },
                        state,
                    );
                    let Some((idx, strat)) = plan.into_iter().find(|(_, s)| !tried.contains(s))
                    else {
                        break None;
                    };
                    if counted_as_waiter {
                        state.waiting_flows = state.waiting_flows.saturating_sub(1);
                        counted_as_waiter = false;
                    }
                    state.recent_handshakes.push_back(now);
                    if !has_winner {
                        state.last_search_at = Some(now);
                    }
                    let count = state.recent_handshakes.len() as u32;
                    self.max_handshakes_per_host_10s
                        .fetch_max(count, Ordering::Relaxed);
                    let is_active_winner = state.active_winner() == Some(idx);
                    if !is_active_winner && state.in_flight.insert(strat) {
                        state.active_searchers = state.active_searchers.saturating_add(1);
                        break Some(StrategyClaimGuard {
                            cache: Arc::clone(self),
                            host_key: Some(host_key.clone()),
                            strategy: strat,
                            idx,
                            released: false,
                        });
                    }
                    break Some(StrategyClaimGuard {
                        cache: Arc::clone(self),
                        host_key: None,
                        strategy: strat,
                        idx,
                        released: true,
                    });
                }
                if !counted_as_waiter {
                    state.waiting_flows = state.waiting_flows.saturating_add(1);
                    counted_as_waiter = true;
                }
                let step = if !pace_rem.is_zero() {
                    pace_rem
                } else {
                    Duration::from_millis(250)
                };
                (Some(Arc::clone(&state.notify)), step)
            };
            let Some(notify) = notify_opt else {
                break None;
            };
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                break None;
            }
            let _ = tokio::time::timeout(rem.min(wait_for), notify.notified()).await;
        };
        if counted_as_waiter {
            if let Some(state) = self.host_states.lock().get_mut(&host_key) {
                state.waiting_flows = state.waiting_flows.saturating_sub(1);
            }
        }
        result
    }

    /// Non-blocking hedged-attempt claim: succeeds ONLY when the host still has spare capacity
    /// inside the 10-handshakes/10s budget, ensuring hedging never breaches host rate limits.
    pub fn try_claim_hedge_guarded(
        self: &Arc<Self>,
        req: &HostClaimReq<'_>,
        tried: &[DesyncStrategy],
    ) -> Option<StrategyClaimGuard> {
        let v6 = req.ip.is_ipv6();
        let norm_str = req.key.and_then(normalize_cache_key)?;
        let host_key = (req.net_gen, v6, norm_str.clone());
        let mut map = self.host_states.lock();
        if map.len() >= 1024 && !map.contains_key(&host_key) {
            map.clear();
        }
        let state = map.entry(host_key.clone()).or_default();
        let now = Instant::now();
        state.prune_handshakes(now);
        let hedge_cap = if state.active_winner().is_some() || state.waiting_flows == 0 {
            MAX_HANDSHAKES_PER_HOST_10S
        } else {
            RESERVED_PARALLEL_SEARCH_CAP
        };
        if state.recent_handshakes.len() >= hedge_cap {
            return None;
        }
        let plan = self.exhaustive_plan_from_state(
            PlanQuery {
                net_gen: req.net_gen,
                ip: req.ip,
                norm_key: Some(&norm_str),
                category: req.category,
                allow_tls_rec: req.allow_tls_rec,
                preferred_first: req.preferred_first,
                slots: AUTO_CHAIN.len(),
                skip_in_flight: true,
            },
            state,
        );
        let (idx, strat) = plan.into_iter().find(|(_, s)| !tried.contains(s))?;
        state.recent_handshakes.push_back(now);
        let count = state.recent_handshakes.len() as u32;
        self.max_handshakes_per_host_10s
            .fetch_max(count, Ordering::Relaxed);
        let is_active_winner = state.active_winner() == Some(idx);
        if !is_active_winner && state.in_flight.insert(strat) {
            state.active_searchers = state.active_searchers.saturating_add(1);
            return Some(StrategyClaimGuard {
                cache: Arc::clone(self),
                host_key: Some(host_key),
                strategy: strat,
                idx,
                released: false,
            });
        }
        Some(StrategyClaimGuard {
            cache: Arc::clone(self),
            host_key: None,
            strategy: strat,
            idx,
            released: true,
        })
    }

    /// Atomically claims the next strategy to probe for `(net_gen, ip, key)` with an RAII
    /// `StrategyClaimGuard`. While this guard is alive, sibling connections to the same host
    /// skip `strategy` (via `in_flight`) unless `strategy` is already the host's active winner.
    /// Dropping the guard without recording a failure leaves `strategy` unpenalized!
    pub fn claim_next_guarded(
        self: &Arc<Self>,
        req: &HostClaimReq<'_>,
        tried: &[DesyncStrategy],
    ) -> Option<StrategyClaimGuard> {
        let HostClaimReq {
            net_gen,
            ip,
            key,
            category,
            allow_tls_rec,
            preferred_first,
        } = *req;
        let v6 = ip.is_ipv6();
        let norm = key.and_then(normalize_cache_key);
        let plan = self.exhaustive_plan_inner(PlanQuery {
            net_gen,
            ip,
            norm_key: norm.as_deref(),
            category,
            allow_tls_rec,
            preferred_first,
            slots: AUTO_CHAIN.len(),
            skip_in_flight: true,
        });
        let (idx, strat) = plan.into_iter().find(|(_, s)| !tried.contains(s))?;

        let host_key = norm.map(|k| (net_gen, v6, k));
        if let Some(ref hk) = host_key {
            let mut map = self.host_states.lock();
            if map.len() >= 1024 && !map.contains_key(hk) {
                map.clear();
            }
            let state = map.entry(hk.clone()).or_default();
            let is_active_winner = state.active_winner() == Some(idx);
            if !is_active_winner && state.in_flight.insert(strat) {
                state.active_searchers = state.active_searchers.saturating_add(1);
                return Some(StrategyClaimGuard {
                    cache: Arc::clone(self),
                    host_key: Some(hk.clone()),
                    strategy: strat,
                    idx,
                    released: false,
                });
            }
        }
        Some(StrategyClaimGuard {
            cache: Arc::clone(self),
            host_key: None,
            strategy: strat,
            idx,
            released: true,
        })
    }

    /// Publishes a provisional winner immediately upon first good server reply (Stage 1.2).
    /// Wakes sibling connections waiting for discovery; does NOT overwrite `reserve` or
    /// mark the winner permanently confirmed until Stage 1.1 confirms `>= 64 KB` or clean EOF.
    pub fn publish_provisional_winner(
        &self,
        net_gen: u64,
        ip: IpAddr,
        key: Option<&str>,
        idx: usize,
    ) {
        let wrapped = idx % AUTO_CHAIN.len();
        let strat = AUTO_CHAIN[wrapped];
        let v6 = ip.is_ipv6();
        let Some(norm) = key.and_then(normalize_cache_key) else {
            return;
        };
        let host_key = (net_gen, v6, norm);
        let mut map = self.host_states.lock();
        if map.len() >= 1024 && !map.contains_key(&host_key) {
            map.clear();
        }
        let state = map.entry(host_key).or_default();
        state.failed.remove(&strat);
        state.provisional = Some(wrapped);
        state.notify.notify_waiters();
    }

    /// Promotes `idx` to a **confirmed** winner for this host (Stage 1.1 Success rule:
    /// `down_bytes >= 64 KB` or clean server EOF). Updates reserve, resets boundary-stall
    /// streak, and records a positive outcome in Bayesian scoring.
    pub fn confirm_host_winner(&self, req: ConfirmHostWinnerReq<'_>) {
        let ConfirmHostWinnerReq {
            net_gen,
            ip,
            key,
            category,
            idx,
            passed_64kb,
            now_ms,
        } = req;
        let wrapped = idx % AUTO_CHAIN.len();
        let strat = AUTO_CHAIN[wrapped];
        let v6 = ip.is_ipv6();
        let failure_kind = if let Some(norm) = key.and_then(normalize_cache_key) {
            let host_key = (net_gen, v6, norm);
            let mut map = self.host_states.lock();
            if map.len() >= 1024 && !map.contains_key(&host_key) {
                map.clear();
            }
            let state = map.entry(host_key).or_default();
            if let Some(prev) = state.confirmed {
                if prev != wrapped {
                    state.reserve = Some(prev);
                }
            }
            state.confirmed = Some(wrapped);
            state.provisional = Some(wrapped);
            state.failed.remove(&strat);
            state.boundary_stall_streak = 0;
            if passed_64kb {
                state.ever_passed_64kb = true;
            }
            let fk = state
                .last_failure_kind
                .unwrap_or(ObservedFailureKind::SilentDrop);
            state.notify.notify_waiters();
            fk
        } else {
            ObservedFailureKind::SilentDrop
        };
        self.record_success_with_category(net_gen, ip, key, category, wrapped);
        self.record_family_success(net_gen, strat);
        self.record_bayesian_outcome(failure_kind, strat, true, now_ms);
    }

    /// Records a real failure of `strategy` on `(net_gen, v6, key)` with its `ObservedFailureKind`.
    /// Revokes any provisional or confirmed winner matching `strategy` and records Bayesian failure.
    pub fn note_host_failure_with_kind(
        &self,
        net_gen: u64,
        v6: bool,
        key: Option<&str>,
        strategy: DesyncStrategy,
        kind: ObservedFailureKind,
        now_ms: u64,
    ) {
        if kind == ObservedFailureKind::NetworkOffline {
            return;
        }
        if let Some(norm) = key.and_then(normalize_cache_key) {
            let host_key = (net_gen, v6, norm);
            let seq = self.fail_seq.fetch_add(1, Ordering::Relaxed) + 1;
            let mut map = self.host_states.lock();
            if map.len() >= 1024 && !map.contains_key(&host_key) {
                map.clear();
            }
            let state = map.entry(host_key).or_default();
            if kind == ObservedFailureKind::ServerTlsAlert {
                // Stage 3.1: Strategy broke TLS handshake -> exclude for host, NOT a DPI block.
                state.excluded_alerts.insert(strategy);
            } else {
                state.failed.insert(strategy, seq);
                state.last_failure_kind = Some(kind);
            }
            let mut revoked = false;
            if state
                .provisional
                .is_some_and(|i| AUTO_CHAIN.get(i).copied() == Some(strategy))
            {
                state.provisional = None;
                revoked = true;
            }
            if state
                .confirmed
                .is_some_and(|i| AUTO_CHAIN.get(i).copied() == Some(strategy))
            {
                state.confirmed = state
                    .reserve
                    .take()
                    .filter(|&r| AUTO_CHAIN.get(r).copied() != Some(strategy));
                revoked = true;
            }
            if revoked {
                self.revoked_winners_count.fetch_add(1, Ordering::Relaxed);
                state.notify.notify_waiters();
            }
        }
        if kind != ObservedFailureKind::ServerTlsAlert {
            self.record_family_failure(net_gen, strategy);
            self.record_bayesian_outcome(kind, strategy, false, now_ms);
        }
    }

    /// Backwards-compatible failure marker (defaults to `ObservedFailureKind::SilentDrop`).
    pub fn note_host_failure(
        &self,
        net_gen: u64,
        v6: bool,
        key: Option<&str>,
        strategy: DesyncStrategy,
    ) {
        self.note_host_failure_with_kind(
            net_gen,
            v6,
            key,
            strategy,
            ObservedFailureKind::SilentDrop,
            0,
        );
    }

    /// Clears a strategy's failure mark on this host (for provisional/confirmed recovery).
    pub fn note_host_success(
        &self,
        net_gen: u64,
        v6: bool,
        key: Option<&str>,
        strategy: DesyncStrategy,
    ) {
        let Some(norm) = key.and_then(normalize_cache_key) else {
            return;
        };
        if let Some(state) = self.host_states.lock().get_mut(&(net_gen, v6, norm)) {
            state.failed.remove(&strategy);
        }
    }

    /// Stage 1.1 Level 2: Records a suspected record-boundary stall (12–40 KB silence on record
    /// boundary without clean server EOF). Returns `true` when 3 consecutive flows to this host
    /// stall without any flow passing 64 KB — revoking the provisional winner and signalling
    /// targeted 64 KB AutoTune verification without penalizing the strategy prematurely.
    pub fn record_boundary_stall_suspicion(
        &self,
        net_gen: u64,
        v6: bool,
        key: Option<&str>,
    ) -> bool {
        let Some(norm) = key.and_then(normalize_cache_key) else {
            return false;
        };
        let host_key = (net_gen, v6, norm);
        let mut map = self.host_states.lock();
        if map.len() >= 1024 && !map.contains_key(&host_key) {
            map.clear();
        }
        let state = map.entry(host_key).or_default();
        if state.ever_passed_64kb {
            return false;
        }
        state.boundary_stall_streak = state.boundary_stall_streak.saturating_add(1);
        if state.boundary_stall_streak >= BOUNDARY_STALL_SUSPICION_THRESHOLD {
            state.boundary_stall_streak = 0;
            if state.provisional.take().is_some() {
                self.revoked_winners_count.fetch_add(1, Ordering::Relaxed);
            }
            state.last_failure_kind = Some(ObservedFailureKind::MidstreamStall);
            state.notify.notify_waiters();
            return true;
        }
        false
    }

    /// Marks that a flow to this host successfully transferred `>= 64 KB`, clearing boundary-stall
    /// suspicion for the host on this network generation.
    pub fn note_host_passed_64kb(&self, net_gen: u64, v6: bool, key: Option<&str>) {
        let Some(norm) = key.and_then(normalize_cache_key) else {
            return;
        };
        if let Some(state) = self.host_states.lock().get_mut(&(net_gen, v6, norm)) {
            state.ever_passed_64kb = true;
            state.boundary_stall_streak = 0;
        }
    }

    /// Returns the last classified `ObservedFailureKind` for this host, if any.
    pub fn host_failure_kind(
        &self,
        net_gen: u64,
        v6: bool,
        key: Option<&str>,
    ) -> Option<ObservedFailureKind> {
        let norm = key.and_then(normalize_cache_key)?;
        self.host_states
            .lock()
            .get(&(net_gen, v6, norm))
            .and_then(|s| s.last_failure_kind)
    }

    /// Test-only helper (gated behind `test-hooks`) that simulates the 10-second per-host
    /// handshake budget window rolling over without clearing failure history, cooldowns,
    /// or Bayesian scores.
    #[cfg(feature = "test-hooks")]
    pub fn reset_host_handshake_window_for_test(&self, net_gen: u64, ip: IpAddr, key: &str) {
        if let Some(norm) = normalize_cache_key(key) {
            if let Some(state) = self
                .host_states
                .lock()
                .get_mut(&(net_gen, ip.is_ipv6(), norm))
            {
                state.recent_handshakes.clear();
                state.last_search_at = None;
                state.notify.notify_waiters();
            }
        }
    }

    /// Builds an exhaustive, family-diverse strategy plan for `(net_gen, ip, key)`:
    /// 1. Host's confirmed or provisional winner (if not failed/excluded)
    /// 2. Optional `preferred_first` (explicit strategy before it fails)
    /// 3. Host's confirmed reserve
    /// 4. Ordering hints from parent domain / category (NEVER treated as confirmed proof!)
    /// 5. Untested strategies round-robin 1 per family, families & strategies ordered by
    ///    Stage 3.2 Bayesian scores and filtered by Stage 3.1 failure action
    /// 6. Previously failed strategies oldest-first (excluding TLS-alert-broken strategies)
    pub fn exhaustive_plan(
        &self,
        net_gen: u64,
        ip: IpAddr,
        key: Option<&str>,
        category: Option<&str>,
        allow_tls_rec: bool,
        slots: usize,
    ) -> Vec<(usize, DesyncStrategy)> {
        let norm = key.and_then(normalize_cache_key);
        self.exhaustive_plan_inner(PlanQuery {
            net_gen,
            ip,
            norm_key: norm.as_deref(),
            category,
            allow_tls_rec,
            preferred_first: None,
            slots,
            skip_in_flight: false,
        })
    }

    fn exhaustive_plan_inner(&self, q: PlanQuery<'_>) -> Vec<(usize, DesyncStrategy)> {
        let v6 = q.ip.is_ipv6();
        let state_copy = q.norm_key.and_then(|k| {
            self.host_states
                .lock()
                .get(&(q.net_gen, v6, k.to_string()))
                .map(|s| HostStateView {
                    host_winner: s.active_winner(),
                    host_reserve: s.reserve,
                    failed: s.failed.clone(),
                    in_flight: s.in_flight.clone(),
                    excluded_alerts: s.excluded_alerts.clone(),
                    failure_kind: s.last_failure_kind,
                })
        });
        self.exhaustive_plan_from_view(q, state_copy.unwrap_or_default())
    }

    fn exhaustive_plan_from_state(
        &self,
        q: PlanQuery<'_>,
        s: &HostSearchState,
    ) -> Vec<(usize, DesyncStrategy)> {
        let view = HostStateView {
            host_winner: s.active_winner(),
            host_reserve: s.reserve,
            failed: s.failed.clone(),
            in_flight: s.in_flight.clone(),
            excluded_alerts: s.excluded_alerts.clone(),
            failure_kind: s.last_failure_kind,
        };
        self.exhaustive_plan_from_view(q, view)
    }

    fn exhaustive_plan_from_view(
        &self,
        q: PlanQuery<'_>,
        view: HostStateView,
    ) -> Vec<(usize, DesyncStrategy)> {
        let PlanQuery {
            net_gen,
            ip,
            norm_key,
            category,
            allow_tls_rec,
            preferred_first,
            slots,
            skip_in_flight,
        } = q;
        let v6 = ip.is_ipv6();
        let HostStateView {
            host_winner,
            host_reserve,
            failed,
            in_flight,
            excluded_alerts,
            failure_kind,
        } = view;

        let ok = |i: usize| {
            let s = AUTO_CHAIN[i];
            (allow_tls_rec || !strategy_uses_tls_record_split(s)) && !excluded_alerts.contains(&s)
        };
        let is_busy = |s: DesyncStrategy| skip_in_flight && in_flight.contains(&s);

        let mut head: Vec<usize> = Vec::new();
        if let Some(w) = host_winner {
            head.push(w);
        }
        if let Some(pref) = preferred_first {
            if let Some(idx) = AUTO_CHAIN.iter().position(|&s| s == pref) {
                if !failed.contains_key(&pref) {
                    head.push(idx);
                }
            }
        }
        if let Some(r) = host_reserve {
            head.push(r);
        }
        // Parent domain & category serve strictly as soft ordering hints (Stage 1.2 item 4).
        {
            let g = self.sni_winners.lock();
            let mut hint_keys: Vec<String> = Vec::new();
            if let Some(k) = norm_key {
                hint_keys.push(k.to_string());
                hint_keys.extend(parent_domain_suffix(k));
            }
            if let Some(c) = category.and_then(normalize_cache_key) {
                hint_keys.push(format!("cat:{c}"));
            }
            for hk in hint_keys {
                if let Some(h) = g.get(&(net_gen, v6, hk)) {
                    if h.confirmed {
                        head.push(h.primary);
                    }
                    head.extend(h.reserve);
                }
            }
        }

        let mut out: Vec<usize> = Vec::new();
        for i in head {
            let s = AUTO_CHAIN[i];
            let is_winner_slot = host_winner == Some(i);
            if ok(i)
                && !failed.contains_key(&s)
                && (is_winner_slot || !is_busy(s))
                && !out.contains(&i)
            {
                out.push(i);
            }
        }

        let eff_kind = failure_kind.unwrap_or(ObservedFailureKind::SilentDrop);
        let score_guard = self.score_table.lock();

        // Group untested strategies by family, prioritizing families allowed by Stage 3.1.
        let mut primary_groups: Vec<(StrategyFamily, VecDeque<usize>)> = Vec::new();
        let mut deprioritized_groups: Vec<(StrategyFamily, VecDeque<usize>)> = Vec::new();
        for (i, &s) in AUTO_CHAIN.iter().enumerate() {
            if !ok(i) || failed.contains_key(&s) || is_busy(s) || out.contains(&i) {
                continue;
            }
            let fam = strategy_family(s);
            let target_groups = if family_allowed_for_failure(fam, failure_kind) {
                &mut primary_groups
            } else {
                &mut deprioritized_groups
            };
            match target_groups.iter_mut().find(|g| g.0 == fam) {
                Some(g) => g.1.push_back(i),
                None => target_groups.push((fam, VecDeque::from([i]))),
            }
        }

        let sort_groups = |groups: &mut Vec<(StrategyFamily, VecDeque<usize>)>| {
            for (_, q) in groups.iter_mut() {
                let mut items: Vec<usize> = q.drain(..).collect();
                items.sort_by(|&a, &b| {
                    let sa = score_guard.strategy_score(eff_kind, AUTO_CHAIN[a]);
                    let sb = score_guard.strategy_score(eff_kind, AUTO_CHAIN[b]);
                    sb.total_cmp(&sa).then_with(|| a.cmp(&b))
                });
                q.extend(items);
            }
            groups.sort_by(|a, b| {
                let fa = score_guard.family_score(eff_kind, a.0);
                let fb = score_guard.family_score(eff_kind, b.0);
                fb.total_cmp(&fa)
            });
        };
        sort_groups(&mut primary_groups);
        sort_groups(&mut deprioritized_groups);
        drop(score_guard);

        while primary_groups.iter().any(|g| !g.1.is_empty()) {
            for g in &mut primary_groups {
                if let Some(i) = g.1.pop_front() {
                    out.push(i);
                }
            }
        }
        // Only append non-matching families when not in strict MidstreamStall skip mode.
        if failure_kind != Some(ObservedFailureKind::MidstreamStall) {
            while deprioritized_groups.iter().any(|g| !g.1.is_empty()) {
                for g in &mut deprioritized_groups {
                    if let Some(i) = g.1.pop_front() {
                        out.push(i);
                    }
                }
            }
        }

        // Finally, append previously failed strategies oldest-first (respecting MidstreamStall filter).
        let mut old: Vec<(u64, usize)> = AUTO_CHAIN
            .iter()
            .enumerate()
            .filter(|(i, s)| {
                ok(*i)
                    && !is_busy(**s)
                    && !out.contains(i)
                    && family_allowed_for_failure(strategy_family(**s), failure_kind)
            })
            .filter_map(|(i, s)| failed.get(s).map(|q| (*q, i)))
            .collect();
        old.sort_unstable();
        out.extend(old.into_iter().map(|(_, i)| i));

        out.into_iter()
            .take(slots)
            .map(|i| (i, AUTO_CHAIN[i]))
            .collect()
    }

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
        self.preferred_for_flow_hierarchical(net_gen, ip, sni_key, None, allow_tls_record_split)
    }

    /// Hierarchical lookup: exact host -> parent domain suffix -> service category -> dst IP -> net winner.
    pub fn preferred_for_flow_hierarchical(
        &self,
        net_gen: u64,
        ip: IpAddr,
        sni_key: Option<&str>,
        category: Option<&str>,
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
        let is_v6 = ip.is_ipv6();
        let sni_guard = self.sni_winners.lock();
        if let Some(key) = sni_key.and_then(normalize_cache_key) {
            if let Some(history) = sni_guard.get(&(net_gen, is_v6, key.clone())) {
                return first_eligible(history.primary);
            }
            if let Some(suffix) = parent_domain_suffix(&key) {
                if let Some(history) = sni_guard.get(&(net_gen, is_v6, suffix)) {
                    return first_eligible(history.primary);
                }
            }
        }
        if let Some(cat) = category.and_then(normalize_cache_key) {
            if let Some(history) = sni_guard.get(&(net_gen, is_v6, format!("cat:{cat}"))) {
                return first_eligible(history.primary);
            }
        }
        drop(sni_guard);
        if let Some(idx) = self.winners.lock().get(&(net_gen, ip)).copied() {
            return first_eligible(idx);
        }
        let start = self.net_winners.lock().get(&net_gen).copied().unwrap_or(0);
        first_eligible(start)
    }

    pub fn reserve_for_flow(&self, net_gen: u64, ip: IpAddr, sni: Option<&str>) -> Option<usize> {
        let key = sni.and_then(normalize_cache_key)?;
        let guard = self.sni_winners.lock();
        if let Some(res) = guard
            .get(&(net_gen, ip.is_ipv6(), key.clone()))
            .and_then(|h| h.reserve)
        {
            return Some(res);
        }
        if let Some(suffix) = parent_domain_suffix(&key) {
            return guard
                .get(&(net_gen, ip.is_ipv6(), suffix))
                .and_then(|h| h.reserve);
        }
        None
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
        self.record_success_with_category(net_gen, ip, sni_key, None, idx);
    }

    pub fn record_success_with_category(
        &self,
        net_gen: u64,
        ip: IpAddr,
        sni_key: Option<&str>,
        category: Option<&str>,
        idx: usize,
    ) {
        let wrapped = idx % AUTO_CHAIN.len();
        let norm_sni = sni_key.and_then(normalize_cache_key);
        let norm_cat = category.and_then(normalize_cache_key);
        if norm_sni.is_some() || norm_cat.is_some() {
            let mut sni_guard = self.sni_winners.lock();
            if sni_guard.len() >= 1024 {
                sni_guard.clear();
            }
            let is_v6 = ip.is_ipv6();
            let mut insert_key = |k: String| {
                let id = (net_gen, is_v6, k);
                let previous = sni_guard.get(&id);
                let reserve = previous.and_then(|history| {
                    if history.confirmed && history.primary != wrapped {
                        Some(history.primary)
                    } else {
                        history.reserve.filter(|r| *r != wrapped)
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
            };
            if let Some(ref key) = norm_sni {
                insert_key(key.clone());
                if let Some(suffix) = parent_domain_suffix(key) {
                    insert_key(suffix);
                }
            }
            if let Some(ref cat) = norm_cat {
                insert_key(format!("cat:{cat}"));
            }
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
        let guard = self.explicit_fallbacks.lock();
        if let Some(hit) = guard.get(&(net_gen, key.to_string())).copied() {
            return Some(hit);
        }
        let mut parts = key.splitn(3, '|');
        if let (Some(host), Some(_ip), Some(mode)) = (parts.next(), parts.next(), parts.next()) {
            if let Some(suffix) = parent_domain_suffix(host) {
                let suffix_key = format!("{suffix}|*|{mode}");
                if let Some(hit) = guard.get(&(net_gen, suffix_key)).copied() {
                    return Some(hit);
                }
            }
        }
        None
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
        let mut parts = key.splitn(3, '|');
        if let (Some(host), Some(_ip), Some(mode)) = (parts.next(), parts.next(), parts.next()) {
            if let Some(suffix) = parent_domain_suffix(host) {
                guard.insert((net_gen, format!("{suffix}|*|{mode}")), strat);
            }
        }
    }

    pub fn clear_explicit_fallback(&self, net_gen: u64, key: &str) {
        if key.is_empty() {
            return;
        }
        let mut guard = self.explicit_fallbacks.lock();
        guard.remove(&(net_gen, key.to_string()));
        let mut parts = key.splitn(3, '|');
        if let (Some(host), Some(_ip), Some(mode)) = (parts.next(), parts.next(), parts.next()) {
            if let Some(suffix) = parent_domain_suffix(host) {
                guard.remove(&(net_gen, format!("{suffix}|*|{mode}")));
            }
        }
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
        self.host_states.lock().clear();
        self.measured_ttls.lock().clear();
        self.working_fake_sni.lock().clear();
        self.score_table.lock().clear();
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
