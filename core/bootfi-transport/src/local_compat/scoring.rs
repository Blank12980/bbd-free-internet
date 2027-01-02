//! Failure-type action routing (Stage 3.1), smoothed Bayesian strategy scoring with
//! 24-hour exponential half-life decay (Stage 3.2), and provider/bundled priors (Stage 3.3).

use std::collections::{BTreeMap, HashMap};

use super::strategy::{strategy_family, strategy_name, DesyncStrategy, StrategyFamily};
use crate::diag_l7::parse_desync_strategy_name;

/// Half-life for decaying per-network strategy counters (24 hours).
pub const STATS_HALF_LIFE_SECS: f64 = 86_400.0;

/// Maximum effective observation weight allowed for external provider priors (`q0`),
/// so local observations on the device rapidly override external hints.
pub const MAX_PROVIDER_PRIOR_WEIGHT: f64 = 6.0;

/// Prior pseudo-count weight for hierarchical Bayesian smoothing (`q_family`, `q_strategy`).
const SMOOTHING_ALPHA: f64 = 2.0;

/// Coarse failure classification driving Stage 3.1 action routing and Stage 3.2 counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ObservedFailureKind {
    /// TCP SYN connect failed while other hosts work -> IP block (skip desync).
    TcpConnectFailed,
    /// ClientHello sent, silent timeout with zero reply -> silent SNI DPI drop.
    SilentDrop,
    /// TCP RST or abrupt EOF immediately after ClientHello -> active SNI DPI reset.
    HandshakeRst,
    /// Connection delivered initial KBs (8–40 KB) then froze while network is alive -> foreign hosting cap.
    MidstreamStall,
    /// Server sent a fatal TLS Alert -> strategy broke the handshake; exclude it, not a DPI block.
    ServerTlsAlert,
    /// Origin returned a country/geo block -> needs external node, not desync.
    ServiceGeoBlock,
    /// QUIC timed out while TCP works -> try QUIC variants or fall back to TCP.
    QuicSilentDrop,
    /// All hosts are silent -> device lost connectivity; record nothing.
    NetworkOffline,
}

impl ObservedFailureKind {
    /// Stable wire token used in persisted `strategy_stats` keys (`"<kind>:<strategy>"`).
    pub const fn as_token(self) -> &'static str {
        match self {
            Self::TcpConnectFailed => "tcp_fail",
            Self::SilentDrop => "silent_drop",
            Self::HandshakeRst => "rst",
            Self::MidstreamStall => "stall",
            Self::ServerTlsAlert => "tls_alert",
            Self::ServiceGeoBlock => "geo_block",
            Self::QuicSilentDrop => "quic_drop",
            Self::NetworkOffline => "offline",
        }
    }

    pub fn from_token(token: &str) -> Option<Self> {
        match token.trim().to_ascii_lowercase().as_str() {
            "tcp_fail" => Some(Self::TcpConnectFailed),
            "silent_drop" => Some(Self::SilentDrop),
            "rst" => Some(Self::HandshakeRst),
            "stall" => Some(Self::MidstreamStall),
            "tls_alert" => Some(Self::ServerTlsAlert),
            "geo_block" => Some(Self::ServiceGeoBlock),
            "quic_drop" => Some(Self::QuicSilentDrop),
            "offline" => Some(Self::NetworkOffline),
            _ => None,
        }
    }
}

/// Recommended high-level response to an observed failure kind (Stage 3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureAction {
    /// Do not enumerate desync strategies; switch to alternate IP / edge pool, then relay/proxy.
    AltIpThenRelay,
    /// Probe desync families round-robin (one strategy per family in turn).
    TryFamiliesRoundRobin { fast_rst_path: bool },
    /// Foreign-hosting 16–34 KB stall: try `FakeTtl` first, skip plain splitting, then alt IP / relay.
    FakeTtlThenAltIpOrRelay,
    /// Exclude this specific strategy for the host; do NOT classify as DPI blocking.
    ExcludeStrategyNotBlock,
    /// Service-side country restriction: exit through an external node, skip desync.
    UseExternalNode,
    /// Probe QUIC evasion variants, otherwise fall back to TCP.
    TryQuicVariantsOrTcp,
    /// Device has no network: do not record stats or mutate cache.
    RecordNothing,
}

/// Pure Stage 3.1 table mapping observed failure kinds to concrete routing actions.
pub const fn decide_failure_action(kind: ObservedFailureKind) -> FailureAction {
    match kind {
        ObservedFailureKind::TcpConnectFailed => FailureAction::AltIpThenRelay,
        ObservedFailureKind::SilentDrop => FailureAction::TryFamiliesRoundRobin {
            fast_rst_path: false,
        },
        ObservedFailureKind::HandshakeRst => FailureAction::TryFamiliesRoundRobin {
            fast_rst_path: true,
        },
        ObservedFailureKind::MidstreamStall => FailureAction::FakeTtlThenAltIpOrRelay,
        ObservedFailureKind::ServerTlsAlert => FailureAction::ExcludeStrategyNotBlock,
        ObservedFailureKind::ServiceGeoBlock => FailureAction::UseExternalNode,
        ObservedFailureKind::QuicSilentDrop => FailureAction::TryQuicVariantsOrTcp,
        ObservedFailureKind::NetworkOffline => FailureAction::RecordNothing,
    }
}

/// Returns whether a strategy family is eligible to try when `kind` has been observed on a host.
/// On `MidstreamStall` (16–34 KB freeze), plain TCP/TLS splitting families (`EarlyRecord`,
/// `RawSplit`, `MicroRecord`, `HoldTimeout`, `Oob`) are skipped so search immediately tries
/// `FakeTtl` before escalating to alternate IP / relay.
pub const fn family_allowed_for_failure(
    family: StrategyFamily,
    kind: Option<ObservedFailureKind>,
) -> bool {
    match kind {
        Some(ObservedFailureKind::MidstreamStall) => matches!(family, StrategyFamily::FakeTtl),
        Some(
            ObservedFailureKind::TcpConnectFailed
            | ObservedFailureKind::ServiceGeoBlock
            | ObservedFailureKind::NetworkOffline,
        ) => false,
        _ => true,
    }
}

/// Prior success rates bundled in the release binary (Stage 3.3, zero network requests).
/// Values are `(wins, attempts)` with `attempts <= 6` so local experience overrides them rapidly.
pub fn bundled_default_priors() -> BTreeMap<&'static str, (f64, f64)> {
    let entries: &[(&str, f64, f64)] = &[
        ("raw_split", 3.7, 5.0),
        ("split1_disorder_sni", 3.5, 5.0),
        ("disorder1_tlsrec_sni", 3.4, 5.0),
        ("raw_multisplit", 3.2, 5.0),
        ("early_two", 3.4, 5.0),
        ("early_name", 3.3, 5.0),
        ("early_four", 3.0, 5.0),
        ("raw_oob", 2.8, 5.0),
        ("split1_oob_sni", 2.8, 5.0),
        ("early_two_hold", 2.8, 5.0),
        ("tlsrec_micro_16", 3.0, 5.0),
        ("fake_ttl_whitelist", 3.8, 5.0),
        ("fake_ttl_tlsrec", 3.0, 5.0),
        ("fake_ttl_oob", 2.8, 5.0),
        ("fake_ttl_early_name", 3.0, 5.0),
    ];
    entries.iter().map(|&(k, w, a)| (k, (w, a))).collect()
}

#[derive(Debug, Clone, Copy, Default)]
struct DecayedCounter {
    wins: f64,
    attempts: f64,
}

impl DecayedCounter {
    fn decay(&mut self, factor: f64) {
        self.wins *= factor;
        self.attempts *= factor;
    }
}

/// Hierarchical Bayesian strategy scorer with 24-hour exponential decay and provider priors.
///
/// Exact formulas (Section 3.2):
/// - `q0          = provider_prior_rate if known else 0.5`
/// - `q_family    = (family_wins + 2 * q0) / (family_attempts + 2)`
/// - `q_strategy  = (wins + 2 * q_family) / (attempts + 2)`
#[derive(Debug, Clone)]
pub struct StrategyScoreTable {
    stats: HashMap<(ObservedFailureKind, DesyncStrategy), DecayedCounter>,
    provider_priors: HashMap<DesyncStrategy, DecayedCounter>,
    last_decay_ms: u64,
}

impl Default for StrategyScoreTable {
    fn default() -> Self {
        let mut table = Self {
            stats: HashMap::new(),
            provider_priors: HashMap::new(),
            last_decay_ms: 0,
        };
        table.load_bundled_priors();
        table
    }
}

impl StrategyScoreTable {
    pub fn new() -> Self {
        Self::default()
    }

    fn load_bundled_priors(&mut self) {
        for (name, (w, a)) in bundled_default_priors() {
            if let Some(strat) = parse_desync_strategy_name(name) {
                let capped_a = a.clamp(0.0, MAX_PROVIDER_PRIOR_WEIGHT);
                let capped_w = w.clamp(0.0, capped_a);
                self.provider_priors.insert(
                    strat,
                    DecayedCounter {
                        wins: capped_w,
                        attempts: capped_a,
                    },
                );
            }
        }
    }

    /// Applies 24-hour half-life exponential decay to all local counters based on elapsed time.
    pub fn apply_decay_if_needed(&mut self, now_ms: u64) {
        if self.last_decay_ms == 0 {
            self.last_decay_ms = now_ms;
            return;
        }
        if now_ms <= self.last_decay_ms {
            return;
        }
        let elapsed_secs = (now_ms - self.last_decay_ms) as f64 / 1000.0;
        if elapsed_secs < 60.0 {
            return;
        }
        let factor = 0.5_f64.powf(elapsed_secs / STATS_HALF_LIFE_SECS);
        for c in self.stats.values_mut() {
            c.decay(factor);
        }
        self.stats.retain(|_, c| c.attempts >= 0.05);
        self.last_decay_ms = now_ms;
    }

    /// Records one confirmed outcome (`win` or `failure`) for `(failure_kind, strategy)`.
    pub fn record_outcome(
        &mut self,
        failure_kind: ObservedFailureKind,
        strategy: DesyncStrategy,
        succeeded: bool,
        now_ms: u64,
    ) {
        if matches!(
            failure_kind,
            ObservedFailureKind::NetworkOffline | ObservedFailureKind::ServerTlsAlert
        ) {
            return;
        }
        self.apply_decay_if_needed(now_ms);
        let entry = self.stats.entry((failure_kind, strategy)).or_default();
        entry.attempts += 1.0;
        if succeeded {
            entry.wins += 1.0;
        }
    }

    /// Imports external `/v2/priors` observations (`[wins, attempts]`), capping each strategy's
    /// prior weight at `MAX_PROVIDER_PRIOR_WEIGHT` (6 observations) so local data dominates quickly.
    pub fn import_provider_priors(&mut self, priors: &BTreeMap<String, [u32; 2]>) {
        for (name, &[raw_w, raw_a]) in priors {
            if raw_a == 0 {
                continue;
            }
            let Some(strat) = parse_desync_strategy_name(name) else {
                continue;
            };
            let w = f64::from(raw_w.min(raw_a));
            let a = f64::from(raw_a);
            let scale = if a > MAX_PROVIDER_PRIOR_WEIGHT {
                MAX_PROVIDER_PRIOR_WEIGHT / a
            } else {
                1.0
            };
            self.provider_priors.insert(
                strat,
                DecayedCounter {
                    wins: w * scale,
                    attempts: a * scale,
                },
            );
        }
    }

    /// Imports persisted per-network `[wins, attempts]` counters keyed by `"<failure_kind>:<strategy>"`
    /// and applies 24h half-life decay from `updated_at_ms` to `now_ms`.
    pub fn import_persisted_stats(
        &mut self,
        persisted: &BTreeMap<String, [u32; 2]>,
        updated_at_ms: Option<u64>,
        now_ms: u64,
    ) {
        let decay = match updated_at_ms {
            Some(ts) if ts > 0 && now_ms > ts => {
                let elapsed_secs = (now_ms - ts) as f64 / 1000.0;
                0.5_f64.powf(elapsed_secs / STATS_HALF_LIFE_SECS)
            }
            _ => 1.0,
        };
        for (key, &[raw_w, raw_a]) in persisted {
            if raw_a == 0 {
                continue;
            }
            let (kind, strat_name) = match key.split_once(':') {
                Some((k, s)) => (
                    ObservedFailureKind::from_token(k).unwrap_or(ObservedFailureKind::SilentDrop),
                    s,
                ),
                None => (ObservedFailureKind::SilentDrop, key.as_str()),
            };
            let Some(strat) = parse_desync_strategy_name(strat_name) else {
                continue;
            };
            let entry = self.stats.entry((kind, strat)).or_default();
            entry.wins += f64::from(raw_w.min(raw_a)) * decay;
            entry.attempts += f64::from(raw_a) * decay;
        }
        self.last_decay_ms = now_ms;
    }

    /// Exports current local counters compactly as `"<failure_kind>:<strategy>" -> [wins, attempts]`.
    pub fn export_stats(&self) -> BTreeMap<String, [u32; 2]> {
        let mut out = BTreeMap::new();
        for (&(kind, strat), c) in &self.stats {
            let attempts = c.attempts.round().clamp(0.0, 10_000.0) as u32;
            if attempts == 0 {
                continue;
            }
            let wins = (c.wins.round().clamp(0.0, f64::from(attempts)) as u32).min(attempts);
            out.insert(
                format!("{}:{}", kind.as_token(), strategy_name(strat)),
                [wins, attempts],
            );
        }
        out
    }

    /// Prior rate `q0` for a strategy family (weighted provider prior if known, else 0.5).
    pub fn family_prior_q0(&self, family: StrategyFamily) -> f64 {
        let mut w_sum = 0.0;
        let mut a_sum = 0.0;
        for (&strat, c) in &self.provider_priors {
            if strategy_family(strat) == family && c.attempts > 0.0 {
                w_sum += c.wins;
                a_sum += c.attempts;
            }
        }
        if a_sum > 0.0 {
            let capped = a_sum.min(MAX_PROVIDER_PRIOR_WEIGHT);
            let scaled_w = w_sum * (capped / a_sum);
            (scaled_w + 0.5) / (capped + 1.0)
        } else {
            0.5
        }
    }

    /// Prior rate `q0` for a specific strategy (if known in provider/bundled priors).
    pub fn strategy_prior_q0(&self, strategy: DesyncStrategy) -> Option<f64> {
        let c = self.provider_priors.get(&strategy)?;
        if c.attempts > 0.0 {
            Some((c.wins / c.attempts).clamp(0.05, 0.95))
        } else {
            None
        }
    }

    /// Computes `q_family = (family_wins + 2 * q0) / (family_attempts + 2)`.
    pub fn family_score(&self, failure_kind: ObservedFailureKind, family: StrategyFamily) -> f64 {
        let q0 = self.family_prior_q0(family);
        let mut fam_wins = 0.0;
        let mut fam_attempts = 0.0;
        for (&(k, strat), c) in &self.stats {
            if k == failure_kind && strategy_family(strat) == family {
                fam_wins += c.wins;
                fam_attempts += c.attempts;
            }
        }
        (fam_wins + SMOOTHING_ALPHA * q0) / (fam_attempts + SMOOTHING_ALPHA)
    }

    /// Computes `q_strategy = (wins + 2 * q_family) / (attempts + 2)`, blending in a gentle
    /// per-strategy provider prior when no local attempts exist yet.
    pub fn strategy_score(
        &self,
        failure_kind: ObservedFailureKind,
        strategy: DesyncStrategy,
    ) -> f64 {
        let fam = strategy_family(strategy);
        let q_family = self.family_score(failure_kind, fam);
        let (mut wins, mut attempts) = self
            .stats
            .get(&(failure_kind, strategy))
            .map(|c| (c.wins, c.attempts))
            .unwrap_or((0.0, 0.0));
        if let Some(p) = self.provider_priors.get(&strategy) {
            // Provider prior acts as a soft anchor (weight capped <= 6 and scaled down to <= 1.0
            // pseudo-observation at strategy level so local experience dominates within 2 trials).
            let prior_weight = (p.attempts / MAX_PROVIDER_PRIOR_WEIGHT).clamp(0.0, 1.0);
            let prior_rate = if p.attempts > 0.0 {
                (p.wins / p.attempts).clamp(0.0, 1.0)
            } else {
                0.5
            };
            wins += prior_rate * prior_weight;
            attempts += prior_weight;
        }
        (wins + SMOOTHING_ALPHA * q_family) / (attempts + SMOOTHING_ALPHA)
    }

    pub fn clear(&mut self) {
        self.stats.clear();
        self.last_decay_ms = 0;
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn failure_action_table_matches_spec() {
        assert_eq!(
            decide_failure_action(ObservedFailureKind::TcpConnectFailed),
            FailureAction::AltIpThenRelay
        );
        assert_eq!(
            decide_failure_action(ObservedFailureKind::MidstreamStall),
            FailureAction::FakeTtlThenAltIpOrRelay
        );
        assert_eq!(
            decide_failure_action(ObservedFailureKind::ServerTlsAlert),
            FailureAction::ExcludeStrategyNotBlock
        );
        assert_eq!(
            decide_failure_action(ObservedFailureKind::ServiceGeoBlock),
            FailureAction::UseExternalNode
        );
        assert_eq!(
            decide_failure_action(ObservedFailureKind::NetworkOffline),
            FailureAction::RecordNothing
        );
        assert!(family_allowed_for_failure(
            StrategyFamily::FakeTtl,
            Some(ObservedFailureKind::MidstreamStall)
        ));
        assert!(!family_allowed_for_failure(
            StrategyFamily::EarlyRecord,
            Some(ObservedFailureKind::MidstreamStall)
        ));
        assert!(!family_allowed_for_failure(
            StrategyFamily::RawSplit,
            Some(ObservedFailureKind::MidstreamStall)
        ));
    }

    #[test]
    fn bayesian_scoring_decay_and_provider_prior_cap() {
        let mut table = StrategyScoreTable::new();
        let now = 1_700_000_000_000u64;
        // Provider sends huge count [1000, 1000], must be capped to weight <= 6.
        let mut priors = BTreeMap::new();
        priors.insert("raw_split".to_string(), [1000, 1000]);
        table.import_provider_priors(&priors);
        let p = table
            .provider_priors
            .get(&DesyncStrategy::RawSplitSni)
            .unwrap();
        assert!((p.attempts - MAX_PROVIDER_PRIOR_WEIGHT).abs() < 1e-6);

        // Local failures quickly outweigh the capped prior.
        for i in 0..4 {
            table.record_outcome(
                ObservedFailureKind::SilentDrop,
                DesyncStrategy::RawSplitSni,
                false,
                now + i * 1000,
            );
            table.record_outcome(
                ObservedFailureKind::SilentDrop,
                DesyncStrategy::TlsRecMicro16,
                true,
                now + i * 1000,
            );
        }
        let s_bad =
            table.strategy_score(ObservedFailureKind::SilentDrop, DesyncStrategy::RawSplitSni);
        let s_good = table.strategy_score(
            ObservedFailureKind::SilentDrop,
            DesyncStrategy::TlsRecMicro16,
        );
        assert!(s_good > s_bad + 0.3, "s_good={s_good}, s_bad={s_bad}");

        // 24h half-life decay halves local counts.
        let day_ms = 86_400_000u64;
        let before_attempts = table
            .stats
            .get(&(
                ObservedFailureKind::SilentDrop,
                DesyncStrategy::TlsRecMicro16,
            ))
            .unwrap()
            .attempts;
        table.apply_decay_if_needed(now + day_ms);
        let after_attempts = table
            .stats
            .get(&(
                ObservedFailureKind::SilentDrop,
                DesyncStrategy::TlsRecMicro16,
            ))
            .unwrap()
            .attempts;
        assert!(
            (after_attempts - before_attempts * 0.5).abs() < 0.05,
            "before={before_attempts}, after={after_attempts}"
        );

        // Export -> import roundtrip preserves keys without hostnames.
        let exported = table.export_stats();
        assert!(exported.contains_key("silent_drop:tlsrec_micro_16"));
    }
}
