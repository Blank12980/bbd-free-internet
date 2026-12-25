use crate::socket::restore_tcp_window_clamp;
use bootfi_model::{LocalCompatProfile, TcpDesyncMode};
use parking_lot::Mutex;
use rand::RngCore;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpStream, UdpSocket};

/// Concrete non-root TCP desync framing strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DesyncStrategy {
    RawSplitSni,
    RawMultiSplitSni,
    MssSplitSni,
    MultiSplitSniTlsRec,
    RawOobSni,
    RawDisorderSni,
    DisorderTlsRec,
    DisOobTlsRec,
    OobTlsRec,
    // Wave 2 custom, hybrid & proprietary mobile-TSPU strategies
    HybridTlsRecOob,
    HybridMssOob,
    HybridDisorderMultiTlsRec,
    OobMultiSplit,
    Ttl2DisorderMss,
    Ttl3DisorderOob,
    TlsRecVerFuzzSni,
    SniMicroLadder,
    HybridWinClampOob,
    Split1OobSni,
    OobPos1,
    FakeTtlTlsRec,
    FakeTtlOob,
    Split1DisorderSni,
    Disorder1TlsRecSni,
    HostFakeSplit,
    FakeTtl3TlsRecOob,
    MultiDisorderSni,
    WinClampMssDisorder,
    EarlyTwo,
    EarlyFour,
    EarlyName,
    EarlyTwoPaced,
    EarlyFourPaced,
    EarlyNamePaced,
    EarlyTwoHold,
    EarlyNameHold,
    TlsRecMicro16,
    TlsRecMicroSniOob,
    DisorderSniHold,
    FakeTtlEarlyName,
    EarlyTwoOob,
    TlsRecMicro8,
    TlsRecRandMicro,
    TlsRecSniSplitHold,
    FakeTtlMicroSni,
    StmsTinySplit,
    DisorderEarlyTwoOob,
    HttpHostMicroSplit,
}

/// High-level evasion mechanism family used for adaptive multi-armed-bandit exploration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StrategyFamily {
    EarlyRecord,
    RawSplit,
    Oob,
    HoldTimeout,
    MicroRecord,
    FakeTtl,
}

/// Maps any concrete `DesyncStrategy` to its primary evasion mechanism family.
pub fn strategy_family(strategy: DesyncStrategy) -> StrategyFamily {
    match strategy {
        DesyncStrategy::EarlyTwo
        | DesyncStrategy::EarlyFour
        | DesyncStrategy::EarlyName
        | DesyncStrategy::EarlyTwoPaced
        | DesyncStrategy::EarlyFourPaced
        | DesyncStrategy::EarlyNamePaced
        | DesyncStrategy::MultiSplitSniTlsRec
        | DesyncStrategy::TlsRecVerFuzzSni => StrategyFamily::EarlyRecord,
        DesyncStrategy::RawSplitSni
        | DesyncStrategy::RawMultiSplitSni
        | DesyncStrategy::MssSplitSni
        | DesyncStrategy::RawDisorderSni
        | DesyncStrategy::DisorderTlsRec
        | DesyncStrategy::HybridDisorderMultiTlsRec
        | DesyncStrategy::Ttl2DisorderMss
        | DesyncStrategy::Split1DisorderSni
        | DesyncStrategy::Disorder1TlsRecSni
        | DesyncStrategy::MultiDisorderSni
        | DesyncStrategy::WinClampMssDisorder
        | DesyncStrategy::HttpHostMicroSplit => StrategyFamily::RawSplit,
        DesyncStrategy::RawOobSni
        | DesyncStrategy::DisOobTlsRec
        | DesyncStrategy::OobTlsRec
        | DesyncStrategy::HybridTlsRecOob
        | DesyncStrategy::HybridMssOob
        | DesyncStrategy::OobMultiSplit
        | DesyncStrategy::Ttl3DisorderOob
        | DesyncStrategy::HybridWinClampOob
        | DesyncStrategy::Split1OobSni
        | DesyncStrategy::OobPos1
        | DesyncStrategy::TlsRecMicroSniOob
        | DesyncStrategy::EarlyTwoOob
        | DesyncStrategy::DisorderEarlyTwoOob => StrategyFamily::Oob,
        DesyncStrategy::EarlyTwoHold
        | DesyncStrategy::EarlyNameHold
        | DesyncStrategy::DisorderSniHold
        | DesyncStrategy::TlsRecSniSplitHold => StrategyFamily::HoldTimeout,
        DesyncStrategy::SniMicroLadder
        | DesyncStrategy::TlsRecMicro16
        | DesyncStrategy::TlsRecMicro8
        | DesyncStrategy::TlsRecRandMicro
        | DesyncStrategy::StmsTinySplit => StrategyFamily::MicroRecord,
        DesyncStrategy::FakeTtlTlsRec
        | DesyncStrategy::FakeTtlOob
        | DesyncStrategy::HostFakeSplit
        | DesyncStrategy::FakeTtl3TlsRecOob
        | DesyncStrategy::FakeTtlEarlyName
        | DesyncStrategy::FakeTtlMicroSni => StrategyFamily::FakeTtl,
    }
}

/// Wave 1 fast core strategies (tested first concurrently).
pub const WAVE1_STRATEGIES: [DesyncStrategy; 12] = [
    DesyncStrategy::EarlyTwo,
    DesyncStrategy::EarlyFour,
    DesyncStrategy::EarlyName,
    DesyncStrategy::RawSplitSni,
    DesyncStrategy::RawOobSni,
    DesyncStrategy::Split1OobSni,
    DesyncStrategy::Split1DisorderSni,
    DesyncStrategy::Disorder1TlsRecSni,
    DesyncStrategy::MultiSplitSniTlsRec,
    DesyncStrategy::MssSplitSni,
    DesyncStrategy::RawMultiSplitSni,
    DesyncStrategy::RawDisorderSni,
];

/// Wave 2 custom, hybrid & non-root fake-TTL strategies (tested only when Wave 1 fails).
pub const WAVE2_STRATEGIES: [DesyncStrategy; 31] = [
    DesyncStrategy::EarlyTwoPaced,
    DesyncStrategy::EarlyFourPaced,
    DesyncStrategy::EarlyNamePaced,
    DesyncStrategy::EarlyTwoHold,
    DesyncStrategy::EarlyNameHold,
    DesyncStrategy::TlsRecSniSplitHold,
    DesyncStrategy::EarlyTwoOob,
    DesyncStrategy::DisorderEarlyTwoOob,
    DesyncStrategy::TlsRecMicro16,
    DesyncStrategy::TlsRecMicro8,
    DesyncStrategy::TlsRecRandMicro,
    DesyncStrategy::StmsTinySplit,
    DesyncStrategy::TlsRecMicroSniOob,
    DesyncStrategy::DisorderSniHold,
    DesyncStrategy::FakeTtlEarlyName,
    DesyncStrategy::FakeTtlMicroSni,
    DesyncStrategy::HttpHostMicroSplit,
    DesyncStrategy::HostFakeSplit,
    DesyncStrategy::FakeTtl3TlsRecOob,
    DesyncStrategy::MultiDisorderSni,
    DesyncStrategy::WinClampMssDisorder,
    DesyncStrategy::FakeTtlTlsRec,
    DesyncStrategy::FakeTtlOob,
    DesyncStrategy::OobPos1,
    DesyncStrategy::HybridMssOob,
    DesyncStrategy::HybridTlsRecOob,
    DesyncStrategy::Ttl2DisorderMss,
    DesyncStrategy::OobMultiSplit,
    DesyncStrategy::SniMicroLadder,
    DesyncStrategy::TlsRecVerFuzzSni,
    DesyncStrategy::HybridWinClampOob,
];

/// Ordered failover strategy chain used when `TcpDesyncMode::Auto` is active,
/// combining proven Wave 1 core methods with top Wave 2 hybrid & non-root fake strategies.
pub const AUTO_CHAIN: [DesyncStrategy; 36] = [
    DesyncStrategy::RawSplitSni,
    DesyncStrategy::EarlyTwo,
    DesyncStrategy::MultiSplitSniTlsRec,
    DesyncStrategy::RawOobSni,
    DesyncStrategy::EarlyName,
    DesyncStrategy::Split1OobSni,
    DesyncStrategy::EarlyFour,
    DesyncStrategy::EarlyTwoPaced,
    DesyncStrategy::EarlyFourPaced,
    DesyncStrategy::EarlyNamePaced,
    DesyncStrategy::EarlyTwoHold,
    DesyncStrategy::EarlyNameHold,
    DesyncStrategy::TlsRecSniSplitHold,
    DesyncStrategy::EarlyTwoOob,
    DesyncStrategy::DisorderEarlyTwoOob,
    DesyncStrategy::TlsRecMicro16,
    DesyncStrategy::TlsRecMicro8,
    DesyncStrategy::TlsRecRandMicro,
    DesyncStrategy::StmsTinySplit,
    DesyncStrategy::TlsRecMicroSniOob,
    DesyncStrategy::DisorderSniHold,
    DesyncStrategy::FakeTtlEarlyName,
    DesyncStrategy::FakeTtlMicroSni,
    DesyncStrategy::HttpHostMicroSplit,
    DesyncStrategy::Split1DisorderSni,
    DesyncStrategy::Disorder1TlsRecSni,
    DesyncStrategy::HostFakeSplit,
    DesyncStrategy::FakeTtl3TlsRecOob,
    DesyncStrategy::MultiDisorderSni,
    DesyncStrategy::WinClampMssDisorder,
    DesyncStrategy::FakeTtlTlsRec,
    DesyncStrategy::FakeTtlOob,
    DesyncStrategy::OobPos1,
    DesyncStrategy::MssSplitSni,
    DesyncStrategy::HybridMssOob,
    DesyncStrategy::SniMicroLadder,
];

/// Stable lowercase identifier for a concrete `DesyncStrategy`.
pub fn strategy_name(strategy: DesyncStrategy) -> &'static str {
    match strategy {
        DesyncStrategy::RawSplitSni => "raw_split",
        DesyncStrategy::RawMultiSplitSni => "raw_multisplit",
        DesyncStrategy::MssSplitSni => "mss_split",
        DesyncStrategy::MultiSplitSniTlsRec => "split",
        DesyncStrategy::RawOobSni => "raw_oob",
        DesyncStrategy::RawDisorderSni => "raw_disorder",
        DesyncStrategy::DisorderTlsRec => "disorder",
        DesyncStrategy::DisOobTlsRec => "disoob",
        DesyncStrategy::OobTlsRec => "oob",
        DesyncStrategy::HybridTlsRecOob => "hybrid_tlsrec_oob",
        DesyncStrategy::HybridMssOob => "hybrid_mss_oob",
        DesyncStrategy::HybridDisorderMultiTlsRec => "hybrid_disorder_tlsrec",
        DesyncStrategy::OobMultiSplit => "oob_multisplit",
        DesyncStrategy::Ttl2DisorderMss => "ttl2_disorder_mss",
        DesyncStrategy::Ttl3DisorderOob => "ttl3_disorder_oob",
        DesyncStrategy::TlsRecVerFuzzSni => "tlsrec_ver_fuzz",
        DesyncStrategy::SniMicroLadder => "sni_micro_ladder",
        DesyncStrategy::HybridWinClampOob => "hybrid_winclamp_oob",
        DesyncStrategy::Split1OobSni => "split1_oob_sni",
        DesyncStrategy::OobPos1 => "oob_pos1",
        DesyncStrategy::FakeTtlTlsRec => "fake_ttl_tlsrec",
        DesyncStrategy::FakeTtlOob => "fake_ttl_oob",
        DesyncStrategy::Split1DisorderSni => "split1_disorder_sni",
        DesyncStrategy::Disorder1TlsRecSni => "disorder1_tlsrec_sni",
        DesyncStrategy::HostFakeSplit => "host_fake_split",
        DesyncStrategy::FakeTtl3TlsRecOob => "fake_ttl3_tlsrec_oob",
        DesyncStrategy::MultiDisorderSni => "multi_disorder_sni",
        DesyncStrategy::WinClampMssDisorder => "winclamp_mss_disorder",
        DesyncStrategy::EarlyTwo => "early_two",
        DesyncStrategy::EarlyFour => "early_four",
        DesyncStrategy::EarlyName => "early_name",
        DesyncStrategy::EarlyTwoPaced => "early_two_paced",
        DesyncStrategy::EarlyFourPaced => "early_four_paced",
        DesyncStrategy::EarlyNamePaced => "early_name_paced",
        DesyncStrategy::EarlyTwoHold => "early_two_hold",
        DesyncStrategy::EarlyNameHold => "early_name_hold",
        DesyncStrategy::TlsRecMicro16 => "tlsrec_micro_16",
        DesyncStrategy::TlsRecMicroSniOob => "tlsrec_micro_sni_oob",
        DesyncStrategy::DisorderSniHold => "disorder_sni_hold",
        DesyncStrategy::FakeTtlEarlyName => "fake_ttl_early_name",
        DesyncStrategy::EarlyTwoOob => "early_two_oob",
        DesyncStrategy::TlsRecMicro8 => "tlsrec_micro_8",
        DesyncStrategy::TlsRecRandMicro => "tlsrec_rand_micro",
        DesyncStrategy::TlsRecSniSplitHold => "tlsrec_sni_split_hold",
        DesyncStrategy::FakeTtlMicroSni => "fake_ttl_micro_sni",
        DesyncStrategy::StmsTinySplit => "stms_tiny_split",
        DesyncStrategy::DisorderEarlyTwoOob => "disorder_early_two_oob",
        DesyncStrategy::HttpHostMicroSplit => "http_host_micro_split",
    }
}

/// Maps a concrete `DesyncStrategy` back to the user-selectable `TcpDesyncMode`.
pub fn strategy_to_desync_mode(strategy: DesyncStrategy) -> TcpDesyncMode {
    match strategy {
        DesyncStrategy::RawSplitSni => TcpDesyncMode::RawSplit,
        DesyncStrategy::RawMultiSplitSni => TcpDesyncMode::RawMultiSplit,
        DesyncStrategy::MssSplitSni => TcpDesyncMode::MssSplit,
        DesyncStrategy::MultiSplitSniTlsRec => TcpDesyncMode::Split,
        DesyncStrategy::RawOobSni | DesyncStrategy::OobTlsRec => TcpDesyncMode::Oob,
        DesyncStrategy::RawDisorderSni | DesyncStrategy::DisorderTlsRec => TcpDesyncMode::Disorder,
        DesyncStrategy::DisOobTlsRec => TcpDesyncMode::DisOob,
        DesyncStrategy::HybridTlsRecOob => TcpDesyncMode::HybridTlsRecOob,
        DesyncStrategy::HybridMssOob => TcpDesyncMode::HybridMssOob,
        DesyncStrategy::HybridDisorderMultiTlsRec => TcpDesyncMode::HybridDisorderTlsRec,
        DesyncStrategy::OobMultiSplit => TcpDesyncMode::OobMultiSplit,
        DesyncStrategy::Ttl2DisorderMss => TcpDesyncMode::Ttl2DisorderMss,
        DesyncStrategy::Ttl3DisorderOob => TcpDesyncMode::Ttl3DisorderOob,
        DesyncStrategy::TlsRecVerFuzzSni => TcpDesyncMode::TlsRecVerFuzz,
        DesyncStrategy::SniMicroLadder => TcpDesyncMode::SniMicroLadder,
        DesyncStrategy::HybridWinClampOob => TcpDesyncMode::HybridWinClampOob,
        DesyncStrategy::Split1OobSni => TcpDesyncMode::Split1OobSni,
        DesyncStrategy::OobPos1 => TcpDesyncMode::OobPos1,
        DesyncStrategy::FakeTtlTlsRec => TcpDesyncMode::FakeTtlTlsRec,
        DesyncStrategy::FakeTtlOob => TcpDesyncMode::FakeTtlOob,
        DesyncStrategy::Split1DisorderSni => TcpDesyncMode::Split1DisorderSni,
        DesyncStrategy::Disorder1TlsRecSni => TcpDesyncMode::Disorder1TlsRecSni,
        DesyncStrategy::HostFakeSplit => TcpDesyncMode::HostFakeSplit,
        DesyncStrategy::FakeTtl3TlsRecOob => TcpDesyncMode::FakeTtl3TlsRecOob,
        DesyncStrategy::MultiDisorderSni => TcpDesyncMode::MultiDisorderSni,
        DesyncStrategy::WinClampMssDisorder => TcpDesyncMode::WinClampMssDisorder,
        DesyncStrategy::EarlyTwo => TcpDesyncMode::EarlyTwo,
        DesyncStrategy::EarlyFour => TcpDesyncMode::EarlyFour,
        DesyncStrategy::EarlyName => TcpDesyncMode::EarlyName,
        DesyncStrategy::EarlyTwoPaced => TcpDesyncMode::EarlyTwoPaced,
        DesyncStrategy::EarlyFourPaced => TcpDesyncMode::EarlyFourPaced,
        DesyncStrategy::EarlyNamePaced => TcpDesyncMode::EarlyNamePaced,
        DesyncStrategy::EarlyTwoHold => TcpDesyncMode::EarlyTwoHold,
        DesyncStrategy::EarlyNameHold => TcpDesyncMode::EarlyNameHold,
        DesyncStrategy::TlsRecMicro16 => TcpDesyncMode::TlsRecMicro16,
        DesyncStrategy::TlsRecMicroSniOob => TcpDesyncMode::TlsRecMicroSniOob,
        DesyncStrategy::DisorderSniHold => TcpDesyncMode::DisorderSniHold,
        DesyncStrategy::FakeTtlEarlyName => TcpDesyncMode::FakeTtlEarlyName,
        DesyncStrategy::EarlyTwoOob => TcpDesyncMode::EarlyTwoOob,
        DesyncStrategy::TlsRecMicro8 => TcpDesyncMode::TlsRecMicro8,
        DesyncStrategy::TlsRecRandMicro => TcpDesyncMode::TlsRecRandMicro,
        DesyncStrategy::TlsRecSniSplitHold => TcpDesyncMode::TlsRecSniSplitHold,
        DesyncStrategy::FakeTtlMicroSni => TcpDesyncMode::FakeTtlMicroSni,
        DesyncStrategy::StmsTinySplit => TcpDesyncMode::StmsTinySplit,
        DesyncStrategy::DisorderEarlyTwoOob => TcpDesyncMode::DisorderEarlyTwoOob,
        DesyncStrategy::HttpHostMicroSplit => TcpDesyncMode::HttpHostMicroSplit,
    }
}

/// Returns the pre-connect `TCP_MAXSEG` MSS clamp to apply for a strategy/profile pair.
pub fn strategy_tcp_mss(strategy: DesyncStrategy, profile: &LocalCompatProfile) -> Option<u16> {
    match strategy {
        DesyncStrategy::MssSplitSni
        | DesyncStrategy::HybridMssOob
        | DesyncStrategy::SniMicroLadder
        | DesyncStrategy::WinClampMssDisorder
        | DesyncStrategy::StmsTinySplit => Some(profile.tcp_mss.unwrap_or(88).clamp(88, 1460)),
        DesyncStrategy::Ttl2DisorderMss => Some(profile.tcp_mss.unwrap_or(104).clamp(88, 1460)),
        _ => profile.tcp_mss.map(|m| m.clamp(88, 1460)),
    }
}

/// Returns pre-connect `TCP_WINDOW_CLAMP` (in bytes) when strategy triggers small server records.
pub fn strategy_tcp_window_clamp(strategy: DesyncStrategy) -> Option<u32> {
    match strategy {
        DesyncStrategy::WinClampMssDisorder | DesyncStrategy::StmsTinySplit => Some(1024),
        DesyncStrategy::HybridWinClampOob => Some(1460),
        _ => None,
    }
}

#[derive(Debug)]
struct StrategyHistory {
    primary: usize,
    reserve: Option<usize>,
    confirmed: bool,
}

#[derive(Debug, Clone, Copy, Default)]
struct FamilyArmStats {
    attempts: u32,
    successes: u32,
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

fn normalize_cache_key(key: &str) -> Option<String> {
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

const MAX_HELLO_PREFIX: usize = 32 * 1024;

enum HelloExtent {
    Partial,
    Complete { wire_len: usize, body_len: usize },
    Invalid,
}

// A single bounded walk covers split record headers and split handshake headers.
// Accumulate only the four length/type bytes until all records are present.
fn hello_extent(input: &[u8]) -> HelloExtent {
    let mut header = [0; 4];
    let mut count = 0;
    let mut offset = 0;
    for _ in 0..16 {
        let data = &input[offset..];
        if data.len() < 5 {
            return if data.is_empty() || data[0] == 22 {
                HelloExtent::Partial
            } else {
                HelloExtent::Invalid
            };
        }
        let Some(end) = tls_client_hello_expected_len(data) else {
            return HelloExtent::Invalid;
        };
        offset += end;
        if offset > MAX_HELLO_PREFIX {
            return HelloExtent::Invalid;
        }
        let Some(record) = data.get(5..end) else {
            return HelloExtent::Partial;
        };
        if count < 4 {
            let n = record.len().min(4 - count);
            header[count..count + n].copy_from_slice(&record[..n]);
        }
        count += record.len();
        if header[0] != 1 {
            return HelloExtent::Invalid;
        }
        if count >= 4 {
            let wanted = 4 + u32::from_be_bytes([0, header[1], header[2], header[3]]) as usize;
            if !(42..=MAX_HELLO_PREFIX).contains(&wanted) || count > wanted {
                return HelloExtent::Invalid;
            }
            if wanted == count {
                return HelloExtent::Complete {
                    wire_len: offset,
                    body_len: count,
                };
            }
        }
    }
    HelloExtent::Invalid
}

pub fn client_hello_incomplete(input: &[u8]) -> bool {
    !input.is_empty() && matches!(hello_extent(input), HelloExtent::Partial)
}

/// Do not retry a prefix containing an HTTP request or a TLS early data record.
pub fn standalone_client_hello(input: &[u8]) -> bool {
    matches!(hello_extent(input),HelloExtent::Complete{wire_len,..} if wire_len==input.len())
}

/// Extract the name from a complete handshake. Keep the common single-record path allocation-free
/// until the name is known. Neither path alters the original wire representation.
pub fn extract_tls_sni_host(payload: &[u8]) -> Option<String> {
    let HelloExtent::Complete { wire_len, body_len } = hello_extent(payload) else {
        return None;
    };
    let mut joined = Vec::new();
    let hello = if wire_len == body_len + 5 {
        &payload[5..wire_len]
    } else {
        let mut data = &payload[..wire_len];
        joined.reserve(body_len);
        while !data.is_empty() {
            let end = tls_client_hello_expected_len(data)?;
            joined.extend_from_slice(data.get(5..end)?);
            data = &data[end..];
        }
        &joined
    };
    let (start, _, end) = find_tls_sni_bounds(hello)?;
    let name = std::str::from_utf8(hello.get(start..end)?).ok()?;
    rustls_pki_types::DnsName::try_from(name).ok()?;
    let norm = name.trim_end_matches('.').to_ascii_lowercase();
    (!norm.is_empty()).then_some(norm)
}

fn matches_domain_suffix(host_lower: &str, suffix: &str) -> bool {
    host_lower == suffix
        || (host_lower.len() > suffix.len()
            && host_lower.ends_with(suffix)
            && host_lower.as_bytes()[host_lower.len() - suffix.len() - 1] == b'.')
}

/// Maps an SNI hostname into BootFI's built-in service hostlist category.
pub fn classify_sni_category(sni: &str) -> &'static str {
    let lower = sni.trim().trim_end_matches('.').to_ascii_lowercase();
    const YOUTUBE_DOMAINS: &[&str] = &[
        "youtube.com",
        "youtu.be",
        "ytimg.com",
        "googlevideo.com",
        "ggpht.com",
        "youtubei.googleapis.com",
        "jnn-pa.googleapis.com",
    ];
    const DISCORD_DOMAINS: &[&str] = &[
        "discord.com",
        "discord.gg",
        "discordapp.com",
        "discordapp.net",
        "discord.media",
        "discordcdn.com",
    ];
    const TELEGRAM_DOMAINS: &[&str] = &["telegram.org", "t.me", "tdesktop.com", "telegra.ph"];
    const WHATSAPP_DOMAINS: &[&str] = &["whatsapp.com", "whatsapp.net", "wa.me"];

    if YOUTUBE_DOMAINS
        .iter()
        .any(|d| matches_domain_suffix(&lower, d))
    {
        "youtube"
    } else if DISCORD_DOMAINS
        .iter()
        .any(|d| matches_domain_suffix(&lower, d))
    {
        "discord"
    } else if TELEGRAM_DOMAINS
        .iter()
        .any(|d| matches_domain_suffix(&lower, d))
    {
        "telegram"
    } else if WHATSAPP_DOMAINS
        .iter()
        .any(|d| matches_domain_suffix(&lower, d))
    {
        "whatsapp"
    } else {
        "other"
    }
}

/// Resolves an explicit per-domain, domain-suffix, or service-category `TcpDesyncMode` override.
pub fn resolve_sni_override_mode(
    sni: Option<&str>,
    map: &BTreeMap<String, TcpDesyncMode>,
) -> Option<TcpDesyncMode> {
    if map.is_empty() {
        return None;
    }
    let host = sni?.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    if let Some(&mode) = map.get(&host) {
        return Some(mode);
    }
    let mut best_suffix: Option<(usize, TcpDesyncMode)> = None;
    for (pat, &mode) in map {
        let mut pat_lower = pat.trim().trim_end_matches('.').to_ascii_lowercase();
        if let Some(stripped) = pat_lower.strip_prefix("*.") {
            pat_lower = stripped.to_string();
        }
        if pat_lower == host {
            return Some(mode);
        }
        if pat_lower.contains('.')
            && matches_domain_suffix(&host, &pat_lower)
            && best_suffix.is_none_or(|(len, _)| pat_lower.len() > len)
        {
            best_suffix = Some((pat_lower.len(), mode));
        }
    }
    if let Some((_, mode)) = best_suffix {
        return Some(mode);
    }
    let cat = classify_sni_category(&host);
    map.get(cat).copied()
}

pub(crate) fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

fn is_v4_socket(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(_) => true,
        IpAddr::V6(v6) => v6.to_ipv4_mapped().is_some(),
    }
}

pub(crate) fn set_tcp_ttl(stream: &TcpStream, ttl: u32) -> Option<u32> {
    let peer = stream.peer_addr().ok()?;
    if is_loopback_ip(peer.ip()) {
        return None;
    }
    let sock = socket2::SockRef::from(stream);
    if is_v4_socket(peer.ip()) {
        let orig = sock.ttl().ok()?;
        sock.set_ttl(ttl.max(1)).ok()?;
        Some(orig)
    } else {
        let orig = sock.unicast_hops_v6().ok()?;
        sock.set_unicast_hops_v6(ttl.max(1)).ok()?;
        Some(orig)
    }
}

pub(crate) fn restore_tcp_ttl(stream: &TcpStream, orig: Option<u32>) {
    let Some(ttl) = orig else {
        return;
    };
    let Ok(peer) = stream.peer_addr() else {
        return;
    };
    let sock = socket2::SockRef::from(stream);
    if is_v4_socket(peer.ip()) {
        let _ = sock.set_ttl(ttl.max(1));
    } else {
        let _ = sock.set_unicast_hops_v6(ttl.max(1));
    }
}

pub(crate) fn set_udp_ttl(sock: &UdpSocket, target: SocketAddr, ttl: u32) -> Option<u32> {
    if is_loopback_ip(target.ip()) {
        return None;
    }
    let sref = socket2::SockRef::from(sock);
    if is_v4_socket(target.ip()) {
        let orig = sref.ttl().ok()?;
        sref.set_ttl(ttl.clamp(1, 255)).ok()?;
        Some(orig)
    } else {
        let orig = sref.unicast_hops_v6().ok()?;
        sref.set_unicast_hops_v6(ttl.clamp(1, 255)).ok()?;
        Some(orig)
    }
}

pub(crate) fn restore_udp_ttl(sock: &UdpSocket, target: SocketAddr, orig: Option<u32>) {
    let Some(ttl) = orig else {
        return;
    };
    let sref = socket2::SockRef::from(sock);
    if is_v4_socket(target.ip()) {
        let _ = sref.set_ttl(ttl.max(1));
    } else {
        let _ = sref.set_unicast_hops_v6(ttl.max(1));
    }
}

/// Sends `data_with_oob` with the trailing byte marked urgent (`MSG_OOB`) on Unix/Android.
/// Falls back cleanly to standard TCP write without the OOB marker if unsupported by the host/OS.
pub async fn send_tcp_oob(stream: &mut TcpStream, data_with_oob: &[u8]) -> io::Result<()> {
    if data_with_oob.is_empty() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        if data_with_oob.is_empty() {
            return Ok(());
        }
        // Send payload bytes normally first, then send ONLY the final 1-byte decoy with MSG_OOB
        // so partial TCP writes can never mark a real payload byte as urgent/OOB.
        if data_with_oob.len() > 1 {
            stream
                .write_all(&data_with_oob[..data_with_oob.len() - 1])
                .await?;
        }
        let oob_tail = &data_with_oob[data_with_oob.len() - 1..];
        loop {
            stream.writable().await?;
            let fd = stream.as_raw_fd();
            let res = stream.try_io(tokio::io::Interest::WRITABLE, || {
                // SAFETY: `fd` is an open, valid TCP stream descriptor owned by `stream`,
                // and `oob_tail` is a valid 1-byte slice for this synchronous call.
                let rc = unsafe {
                    libc::send(
                        fd,
                        oob_tail.as_ptr().cast::<libc::c_void>(),
                        oob_tail.len(),
                        libc::MSG_OOB,
                    )
                };
                if rc < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(rc as usize)
                }
            });
            match res {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "MSG_OOB send wrote 0 bytes",
                    ));
                }
                Ok(_) => return stream.flush().await,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e)
                    if e.raw_os_error() == Some(libc::EOPNOTSUPP)
                        || e.raw_os_error() == Some(libc::EINVAL) =>
                {
                    return stream.flush().await;
                }
                Err(e) => return Err(e),
            }
        }
    }
    #[cfg(not(unix))]
    {
        let fallback_end = data_with_oob.len().saturating_sub(1);
        if fallback_end > 0 {
            stream.write_all(&data_with_oob[..fallback_end]).await?;
        }
        stream.flush().await
    }
}

/// Returns total wire byte length of a leading TLS record (`5 + rec_len`) when `prefix` starts
/// with a TLS ClientHello-compatible handshake header, up to RFC 8446 16 KiB record bounds.
pub fn tls_client_hello_expected_len(prefix: &[u8]) -> Option<usize> {
    if prefix.len() < 5 || prefix[0] != 0x16 || prefix[1] != 0x03 {
        return None;
    }
    let rec_len = u16::from_be_bytes([prefix[3], prefix[4]]) as usize;
    if (1..=16_384).contains(&rec_len) {
        Some(5 + rec_len)
    } else {
        None
    }
}

/// Splits a plain HTTP request across the `Host:` header value, optionally applying `hOsT` case-mix.
pub fn split_http_host_request(data: &[u8], mix_case: bool) -> Option<(Vec<u8>, Vec<u8>)> {
    const METHODS: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"DELETE ",
        b"OPTIONS ",
        b"PATCH ",
        b"CONNECT ",
    ];
    if !METHODS.iter().any(|m| data.starts_with(m)) {
        return None;
    }
    let hdr_end = data
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(data.len());

    let mut pos = data[..hdr_end].windows(2).position(|w| w == b"\r\n")? + 2;
    while pos + 5 <= hdr_end {
        let next_crlf = data[pos..hdr_end]
            .windows(2)
            .position(|w| w == b"\r\n")
            .map(|rel| pos + rel)
            .unwrap_or(hdr_end);
        if data[pos..next_crlf].len() >= 5 && data[pos..pos + 5].eq_ignore_ascii_case(b"host:") {
            let mut val_start = pos + 5;
            while val_start < next_crlf && (data[val_start] == b' ' || data[val_start] == b'\t') {
                val_start += 1;
            }
            if next_crlf > val_start + 3 {
                let mut rewritten = data.to_vec();
                if mix_case {
                    rewritten[pos..pos + 4].copy_from_slice(b"hOsT");
                }
                let cut = val_start + (next_crlf - val_start) / 2;
                let first = rewritten[..cut].to_vec();
                let second = rewritten[cut..].to_vec();
                return Some((first, second));
            }
        }
        if next_crlf >= hdr_end {
            break;
        }
        pos = next_crlf + 2;
    }
    None
}

/// Returns true if an outbound UDP datagram on port 443 resembles a QUIC handshake/Initial or Short Header packet.
pub fn is_quic_443_datagram(dst_port: u16, payload: &[u8]) -> bool {
    dst_port == 443 && payload.len() >= 20 && ((payload[0] & 0xc0) != 0 || payload.len() >= 1200)
}

/// Returns true when `payload` starts with a WhatsApp Noise_XX handshake header
/// (`WA<major><minor>` with binary major/minor version, or `ED\x00<1..=4>` edge routing header).
/// These binary frames must never be split with DPI desync, OOB urgent bytes, or low TTL.
pub fn is_whatsapp_noise_handshake(payload: &[u8]) -> bool {
    if payload.len() >= 4 {
        if payload[0] == b'W'
            && payload[1] == b'A'
            && (2..=12).contains(&payload[2])
            && payload[3] <= 12
        {
            return true;
        }
        if payload[0] == b'E'
            && payload[1] == b'D'
            && payload[2] == 0x00
            && (1..=4).contains(&payload[3])
        {
            return true;
        }
    }
    false
}

/// Returns true for short partial prefixes of a WhatsApp `WA`/`ED` handshake as well as
/// complete headers matching [`is_whatsapp_noise_handshake`].
pub fn is_whatsapp_noise_prefix(payload: &[u8]) -> bool {
    match payload {
        b"W" | b"WA" | b"E" | b"ED" | b"ED\x00" => true,
        [b'W', b'A', ver] => (2..=12).contains(ver),
        _ => is_whatsapp_noise_handshake(payload),
    }
}

/// Parses the expected total byte length of a WhatsApp Noise_XX ClientHello frame
/// (optional `ED\x00<1..=4>` edge routing block followed by `WA<major><minor>` + 3-byte length).
pub fn whatsapp_noise_handshake_expected_len(payload: &[u8]) -> Option<usize> {
    let mut offset = 0usize;
    if payload.len() >= 4
        && payload[0] == b'E'
        && payload[1] == b'D'
        && payload[2] == 0x00
        && (1..=4).contains(&payload[3])
    {
        if payload.len() < 7 {
            return None;
        }
        let edge_len =
            ((payload[4] as usize) << 16) | ((payload[5] as usize) << 8) | (payload[6] as usize);
        if edge_len > 4096 {
            return None;
        }
        offset = 7 + edge_len;
    }

    if payload.len() < offset + 7 {
        return None;
    }
    if payload[offset] != b'W'
        || payload[offset + 1] != b'A'
        || !(2..=12).contains(&payload[offset + 2])
        || payload[offset + 3] > 12
    {
        return None;
    }
    let hs_len = ((payload[offset + 4] as usize) << 16)
        | ((payload[offset + 5] as usize) << 8)
        | (payload[offset + 6] as usize);
    if !(1..=16_384).contains(&hs_len) {
        return None;
    }
    let total = offset.checked_add(7)?.checked_add(hs_len)?;
    (total <= 20_480).then_some(total)
}

/// Returns true while `payload` looks like an incomplete WhatsApp Noise_XX ClientHello
/// (partial `ED`/`WA` header or body shorter than the declared frame length).
pub fn whatsapp_noise_handshake_incomplete(payload: &[u8]) -> bool {
    if !is_whatsapp_noise_prefix(payload) {
        return false;
    }
    if let Some(expected) = whatsapp_noise_handshake_expected_len(payload) {
        return payload.len() < expected;
    }
    if payload.len() >= 4
        && payload[0] == b'E'
        && payload[1] == b'D'
        && payload[2] == 0x00
        && (1..=4).contains(&payload[3])
    {
        if payload.len() >= 7 {
            let edge_len = ((payload[4] as usize) << 16)
                | ((payload[5] as usize) << 8)
                | (payload[6] as usize);
            if edge_len > 4096 {
                return false;
            }
            let wa_off = 7 + edge_len;
            if payload.len() >= wa_off + 7 {
                // Length was present but invalid / out of range.
                return false;
            }
            if payload.len() >= wa_off + 4 {
                if payload[wa_off] != b'W'
                    || payload[wa_off + 1] != b'A'
                    || !(2..=12).contains(&payload[wa_off + 2])
                    || payload[wa_off + 3] > 12
                {
                    return false;
                }
            } else if payload.len() > wa_off {
                let tail = &payload[wa_off..];
                if tail[0] != b'W'
                    || (tail.len() >= 2 && tail[1] != b'A')
                    || (tail.len() >= 3 && !(2..=12).contains(&tail[2]))
                {
                    return false;
                }
            }
        }
        return payload.len() < 4103;
    }
    if payload.len() >= 7 && payload[0] == b'W' && payload[1] == b'A' {
        return false;
    }
    payload.len() < 4103
}

/// Returns true for standard OS/OEM captive-portal & connectivity-check hostnames
/// that should bypass DPI mutation so validation probes stay fast and unmodified.
pub fn is_os_connectivity_check_host(host: &str) -> bool {
    let norm = host.trim().trim_end_matches('.').to_ascii_lowercase();
    matches!(
        norm.as_str(),
        "connectivitycheck.gstatic.com"
            | "connectivitycheck.android.com"
            | "clients1.google.com"
            | "clients3.google.com"
            | "connect.rom.miui.com"
            | "connectivitycheck.platform.hicloud.com"
            | "connectivitycheck.cbg-app.huawei.com"
            | "wifi.vivo.com.cn"
            | "captive.apple.com"
            | "www.msftconnecttest.com"
            | "www.msftncsi.com"
            | "dns.msftncsi.com"
            | "detectportal.firefox.com"
            | "nmcheck.gnome.org"
            | "networkcheck.kde.org"
    )
}

/// Returns true when `payload` starts with a plain HTTP `GET`/`HEAD` connectivity probe path.
pub fn is_connectivity_204_http_request(payload: &[u8]) -> bool {
    let cap = payload.len().min(256);
    let head = &payload[..cap];
    let line_end = head.windows(2).position(|w| w == b"\r\n").unwrap_or(cap);
    let Ok(line) = std::str::from_utf8(&head[..line_end]) else {
        return false;
    };
    let rest = if let Some(r) = line.strip_prefix("GET ") {
        r
    } else if let Some(r) = line.strip_prefix("HEAD ") {
        r
    } else {
        return false;
    };
    let Some((target, _)) = rest.split_once(' ') else {
        return false;
    };
    const PROBE_PATHS: [&str; 6] = [
        "/generate_204",
        "/gen_204",
        "/hotspot-detect.html",
        "/connecttest.txt",
        "/ncsi.txt",
        "/canonical.html",
    ];
    PROBE_PATHS.iter().any(|&p| {
        target == p
            || target
                .strip_prefix(p)
                .is_some_and(|suffix| suffix.starts_with('?'))
    })
}

/// Returns true when `payload` is a STUN Binding Request (WhatsApp/WebRTC/Discord ICE)
/// or Discord Voice IP Discovery packet, excluding live RTP voice media frames.
pub fn is_voice_discovery_udp(payload: &[u8]) -> bool {
    let is_stun_binding = payload.len() >= 20
        && payload[0] == 0x00
        && payload[1] == 0x01
        && payload[4..8] == [0x21, 0x12, 0xa4, 0x42];
    let is_discord_ip_discovery = payload.len() == 74 && payload[0..4] == [0x00, 0x01, 0x00, 0x46];
    is_stun_binding || is_discord_ip_discovery
}

/// Returns `(sni_start, sni_mid, sni_end)` offsets inside a raw TLS ClientHello record payload.
pub fn find_tls_sni_bounds(rec_payload: &[u8]) -> Option<(usize, usize, usize)> {
    // Handshake: type(1)=0x01 ClientHello, len(3), legacy_ver(2), random(32) -> sid_len at 38
    if rec_payload.len() < 42 || rec_payload[0] != 0x01 {
        return None;
    }
    let mut pos = 38;
    let sid_len = *rec_payload.get(pos)? as usize;
    pos += 1 + sid_len;
    let cs_len = u16::from_be_bytes([*rec_payload.get(pos)?, *rec_payload.get(pos + 1)?]) as usize;
    pos += 2 + cs_len;
    let comp_len = *rec_payload.get(pos)? as usize;
    pos += 1 + comp_len;
    let ext_len = u16::from_be_bytes([*rec_payload.get(pos)?, *rec_payload.get(pos + 1)?]) as usize;
    pos += 2;
    let ext_end = (pos + ext_len).min(rec_payload.len());
    while pos + 4 <= ext_end {
        let etype = u16::from_be_bytes([rec_payload[pos], rec_payload[pos + 1]]);
        let elen = u16::from_be_bytes([rec_payload[pos + 2], rec_payload[pos + 3]]) as usize;
        pos += 4;
        if pos + elen > ext_end {
            break;
        }
        if etype == 0x0000 && elen >= 6 {
            let list_len = u16::from_be_bytes([rec_payload[pos], rec_payload[pos + 1]]) as usize;
            let name_len =
                u16::from_be_bytes([rec_payload[pos + 3], rec_payload[pos + 4]]) as usize;
            if list_len + 2 != elen || name_len + 5 != elen || rec_payload[pos + 2] != 0 {
                return None;
            }
            let name_start = pos + 5;
            let name_end = pos + elen;
            if name_start < name_end {
                let mid = name_start + (name_end - name_start) / 2;
                return Some((name_start, mid, name_end));
            }
        }
        pos += elen;
    }
    None
}

fn find_tls_sni_mid_offset(rec_payload: &[u8]) -> Option<usize> {
    find_tls_sni_bounds(rec_payload).map(|(_, mid, _)| mid)
}

/// Splits a leading TLS ClientHello record into two valid 5-byte-framed TLS records at an
/// exact payload byte offset (clamped to `[2, rec_len - 2]`).
pub(crate) fn split_tls_client_hello_record_at(
    data: &[u8],
    split_offset: usize,
) -> Option<(Vec<u8>, Vec<u8>)> {
    if data.len() < 9 || data[0] != 0x16 || data[1] != 0x03 {
        return None;
    }
    let rec_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    if 5 + rec_len > data.len() || rec_len < 4 {
        return None;
    }
    let payload = &data[5..5 + rec_len];
    let trailing = &data[5 + rec_len..];
    let cut = split_offset.clamp(2, rec_len - 2);
    let (p1, p2) = payload.split_at(cut);

    let mut r1 = Vec::with_capacity(5 + p1.len());
    r1.extend_from_slice(&[0x16, data[1], data[2]]);
    r1.extend_from_slice(&(p1.len() as u16).to_be_bytes());
    r1.extend_from_slice(p1);

    let mut r2 = Vec::with_capacity(5 + p2.len() + trailing.len());
    r2.extend_from_slice(&[0x16, data[1], data[2]]);
    r2.extend_from_slice(&(p2.len() as u16).to_be_bytes());
    r2.extend_from_slice(p2);
    r2.extend_from_slice(trailing);

    Some((r1, r2))
}

/// Splits a leading TLS ClientHello record into two valid 5-byte-framed TLS records.
/// Prefers splitting inside the SNI extension when present, preserving any trailing bytes.
pub fn split_tls_client_hello_record(
    data: &[u8],
    split_offset: usize,
) -> Option<(Vec<u8>, Vec<u8>)> {
    if data.len() < 9 || data[0] != 0x16 || data[1] != 0x03 {
        return None;
    }
    let rec_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    if 5 + rec_len > data.len() || rec_len < 4 {
        return None;
    }
    let payload = &data[5..5 + rec_len];
    let preferred = find_tls_sni_mid_offset(payload).unwrap_or(split_offset);
    split_tls_client_hello_record_at(data, preferred)
}

/// Returns an exact split byte offset inside the intact TLS ClientHello record (`5 + sni_mid`
/// when SNI is present, or `fallback_pos` within bounds when SNI is absent).
fn find_raw_tls_sni_split_offset(payload: &[u8], fallback_pos: usize) -> Option<usize> {
    let exp = tls_client_hello_expected_len(payload)?;
    if exp > payload.len() {
        return None;
    }
    if let Some((_, sni_mid, _)) = find_tls_sni_bounds(&payload[5..exp]) {
        return Some((5 + sni_mid).clamp(6, payload.len().saturating_sub(1)));
    }
    if payload.len() >= 4 {
        Some(fallback_pos.clamp(2, payload.len().saturating_sub(1)))
    } else {
        None
    }
}

/// Splits a valid TLS ClientHello record into up to 4 intact-record TCP chunks cutting across
/// the SNI (`start+1`, `mid`, `end-1`), preserving exact TLS bytes without adding `tlsrec` headers.
pub fn build_raw_multi_split_sni_chunks(
    payload: &[u8],
    fallback_pos: usize,
) -> Option<Vec<Vec<u8>>> {
    let exp = tls_client_hello_expected_len(payload)?;
    if exp > payload.len() {
        return None;
    }
    let len = payload.len();
    if let Some((sni_start, sni_mid, sni_end)) = find_tls_sni_bounds(&payload[5..exp]) {
        let c1 = (5 + sni_start + 1).clamp(1, len.saturating_sub(1));
        let c2 = (5 + sni_mid).clamp(c1, len.saturating_sub(1));
        let c3 = (5 + sni_end.saturating_sub(1)).clamp(c2, len.saturating_sub(1));
        let mut cuts = Vec::with_capacity(3);
        for c in [c1, c2, c3] {
            if c > 0 && c < len && cuts.last().copied() != Some(c) {
                cuts.push(c);
            }
        }
        if cuts.is_empty() {
            return Some(vec![payload.to_vec()]);
        }
        let mut chunks = Vec::with_capacity(cuts.len() + 1);
        let mut prev = 0usize;
        for c in cuts {
            chunks.push(payload[prev..c].to_vec());
            prev = c;
        }
        chunks.push(payload[prev..].to_vec());
        return Some(chunks);
    }
    if len >= 4 {
        let cut = fallback_pos.clamp(2, len.saturating_sub(1));
        Some(vec![payload[..cut].to_vec(), payload[cut..].to_vec()])
    } else {
        None
    }
}

/// Splits a leading TLS ClientHello record into 3 or 4 valid 5-byte-framed TLS records slicing
/// across the SNI extension (`sni_start+1`, `sni_mid`, `sni_end-1`). When `fuzz_legacy_version` is
/// true, alternates record legacy version between `0x03 0x01` (TLS 1.0) and `0x03 0x03` (TLS 1.2).
pub fn split_tls_client_hello_multi_record(
    data: &[u8],
    cuts_count: usize,
    fuzz_legacy_version: bool,
) -> Option<Vec<Vec<u8>>> {
    let exp = tls_client_hello_expected_len(data)?;
    if exp > data.len() || exp < 16 {
        return None;
    }
    let rec_len = exp - 5;
    let payload = &data[5..exp];
    let trailing = &data[exp..];

    let mut cut_points = Vec::with_capacity(4);
    if let Some((sni_start, sni_mid, sni_end)) = find_tls_sni_bounds(payload) {
        if cuts_count >= 4 {
            cut_points.push((sni_start + 1).clamp(2, rec_len.saturating_sub(3)));
            cut_points.push(sni_mid.clamp(2, rec_len.saturating_sub(2)));
            cut_points.push(
                sni_end
                    .saturating_sub(1)
                    .clamp(2, rec_len.saturating_sub(1)),
            );
        } else {
            cut_points.push((sni_start + 1).clamp(2, rec_len.saturating_sub(2)));
            cut_points.push(sni_mid.clamp(2, rec_len.saturating_sub(1)));
        }
    } else {
        cut_points.push((rec_len / 3).max(2));
        if cuts_count >= 4 && rec_len >= 12 {
            cut_points.push(((rec_len * 2) / 3).max(4));
        }
    }

    cut_points.sort_unstable();
    cut_points.dedup();
    cut_points.retain(|&c| c > 1 && c < rec_len.saturating_sub(1));
    if cut_points.is_empty() {
        cut_points.push(rec_len / 2);
    }

    let mut records = Vec::with_capacity(cut_points.len() + 1);
    let mut prev = 0usize;
    let total_slices = cut_points.len() + 1;
    for (idx, cut) in cut_points
        .into_iter()
        .chain(std::iter::once(rec_len))
        .enumerate()
    {
        let slice = &payload[prev..cut];
        prev = cut;
        let is_last = idx + 1 == total_slices;
        let mut rec =
            Vec::with_capacity(5 + slice.len() + if is_last { trailing.len() } else { 0 });
        let ver_minor = if fuzz_legacy_version {
            if idx % 2 == 0 {
                0x01
            } else {
                0x03
            }
        } else {
            data[2]
        };
        rec.extend_from_slice(&[0x16, data[1], ver_minor]);
        rec.extend_from_slice(&(slice.len() as u16).to_be_bytes());
        rec.extend_from_slice(slice);
        if is_last && !trailing.is_empty() {
            rec.extend_from_slice(trailing);
        }
        records.push(rec);
    }
    Some(records)
}

/// Builds fine-grained TCP segments: 1-byte TLS record header, prefix before SNI, 2–3 byte rungs
/// walking directly across the SNI hostname, and trailing ClientHello suffix.
pub fn build_sni_micro_ladder_chunks(payload: &[u8]) -> Option<Vec<Vec<u8>>> {
    let exp = tls_client_hello_expected_len(payload)?;
    if exp > payload.len() || payload.len() < 12 {
        return None;
    }
    let (sni_start, _, sni_end) = find_tls_sni_bounds(&payload[5..exp])?;
    let wire_sni_start = (5 + sni_start).min(payload.len());
    let wire_sni_end = (5 + sni_end).min(payload.len());
    if wire_sni_start >= wire_sni_end {
        return None;
    }
    let mut chunks = Vec::with_capacity(12);
    chunks.push(payload[..1].to_vec());
    if wire_sni_start > 1 {
        chunks.push(payload[1..wire_sni_start].to_vec());
    }
    let mut pos = wire_sni_start;
    while pos < wire_sni_end {
        let step = if (pos - wire_sni_start) % 2 == 0 {
            2
        } else {
            3
        };
        let next = (pos + step).min(wire_sni_end);
        chunks.push(payload[pos..next].to_vec());
        pos = next;
    }
    if wire_sni_end < payload.len() {
        chunks.push(payload[wire_sni_end..].to_vec());
    }
    Some(chunks)
}

pub fn resolve_strategy(
    mode: TcpDesyncMode,
    override_opt: Option<DesyncStrategy>,
) -> DesyncStrategy {
    if let Some(s) = override_opt {
        return s;
    }
    match mode {
        TcpDesyncMode::Auto | TcpDesyncMode::RawSplit => DesyncStrategy::RawSplitSni,
        TcpDesyncMode::RawMultiSplit => DesyncStrategy::RawMultiSplitSni,
        TcpDesyncMode::MssSplit => DesyncStrategy::MssSplitSni,
        TcpDesyncMode::Split => DesyncStrategy::MultiSplitSniTlsRec,
        TcpDesyncMode::Oob => DesyncStrategy::RawOobSni,
        TcpDesyncMode::Disorder => DesyncStrategy::RawDisorderSni,
        TcpDesyncMode::DisOob => DesyncStrategy::DisOobTlsRec,
        TcpDesyncMode::HybridTlsRecOob => DesyncStrategy::HybridTlsRecOob,
        TcpDesyncMode::HybridMssOob => DesyncStrategy::HybridMssOob,
        TcpDesyncMode::HybridDisorderTlsRec => DesyncStrategy::HybridDisorderMultiTlsRec,
        TcpDesyncMode::OobMultiSplit => DesyncStrategy::OobMultiSplit,
        TcpDesyncMode::Ttl2DisorderMss => DesyncStrategy::Ttl2DisorderMss,
        TcpDesyncMode::Ttl3DisorderOob => DesyncStrategy::Ttl3DisorderOob,
        TcpDesyncMode::TlsRecVerFuzz => DesyncStrategy::TlsRecVerFuzzSni,
        TcpDesyncMode::SniMicroLadder => DesyncStrategy::SniMicroLadder,
        TcpDesyncMode::HybridWinClampOob => DesyncStrategy::HybridWinClampOob,
        TcpDesyncMode::Split1OobSni => DesyncStrategy::Split1OobSni,
        TcpDesyncMode::OobPos1 => DesyncStrategy::OobPos1,
        TcpDesyncMode::FakeTtlTlsRec => DesyncStrategy::FakeTtlTlsRec,
        TcpDesyncMode::FakeTtlOob => DesyncStrategy::FakeTtlOob,
        TcpDesyncMode::Split1DisorderSni => DesyncStrategy::Split1DisorderSni,
        TcpDesyncMode::Disorder1TlsRecSni => DesyncStrategy::Disorder1TlsRecSni,
        TcpDesyncMode::HostFakeSplit => DesyncStrategy::HostFakeSplit,
        TcpDesyncMode::FakeTtl3TlsRecOob => DesyncStrategy::FakeTtl3TlsRecOob,
        TcpDesyncMode::MultiDisorderSni => DesyncStrategy::MultiDisorderSni,
        TcpDesyncMode::WinClampMssDisorder => DesyncStrategy::WinClampMssDisorder,
        TcpDesyncMode::EarlyTwo => DesyncStrategy::EarlyTwo,
        TcpDesyncMode::EarlyFour => DesyncStrategy::EarlyFour,
        TcpDesyncMode::EarlyName => DesyncStrategy::EarlyName,
        TcpDesyncMode::EarlyTwoPaced => DesyncStrategy::EarlyTwoPaced,
        TcpDesyncMode::EarlyFourPaced => DesyncStrategy::EarlyFourPaced,
        TcpDesyncMode::EarlyNamePaced => DesyncStrategy::EarlyNamePaced,
        TcpDesyncMode::EarlyTwoHold => DesyncStrategy::EarlyTwoHold,
        TcpDesyncMode::EarlyNameHold => DesyncStrategy::EarlyNameHold,
        TcpDesyncMode::TlsRecMicro16 => DesyncStrategy::TlsRecMicro16,
        TcpDesyncMode::TlsRecMicroSniOob => DesyncStrategy::TlsRecMicroSniOob,
        TcpDesyncMode::DisorderSniHold => DesyncStrategy::DisorderSniHold,
        TcpDesyncMode::FakeTtlEarlyName => DesyncStrategy::FakeTtlEarlyName,
        TcpDesyncMode::EarlyTwoOob => DesyncStrategy::EarlyTwoOob,
        TcpDesyncMode::TlsRecMicro8 => DesyncStrategy::TlsRecMicro8,
        TcpDesyncMode::TlsRecRandMicro => DesyncStrategy::TlsRecRandMicro,
        TcpDesyncMode::TlsRecSniSplitHold => DesyncStrategy::TlsRecSniSplitHold,
        TcpDesyncMode::FakeTtlMicroSni => DesyncStrategy::FakeTtlMicroSni,
        TcpDesyncMode::StmsTinySplit => DesyncStrategy::StmsTinySplit,
        TcpDesyncMode::DisorderEarlyTwoOob => DesyncStrategy::DisorderEarlyTwoOob,
        TcpDesyncMode::HttpHostMicroSplit => DesyncStrategy::HttpHostMicroSplit,
    }
}

fn split_http_host_chunks(data: &[u8], mix_case: bool) -> Option<Vec<Vec<u8>>> {
    let (h1, h2) = split_http_host_request(data, mix_case)?;
    if h1.len() >= 4 {
        Some(vec![h1[..2].to_vec(), h1[2..].to_vec(), h2])
    } else {
        Some(vec![h1, h2])
    }
}

fn strategy_prefers_oob(strategy: DesyncStrategy) -> bool {
    matches!(
        strategy,
        DesyncStrategy::RawOobSni
            | DesyncStrategy::OobTlsRec
            | DesyncStrategy::DisOobTlsRec
            | DesyncStrategy::HybridTlsRecOob
            | DesyncStrategy::HybridMssOob
            | DesyncStrategy::OobMultiSplit
            | DesyncStrategy::Ttl3DisorderOob
            | DesyncStrategy::HybridWinClampOob
            | DesyncStrategy::Split1OobSni
            | DesyncStrategy::OobPos1
            | DesyncStrategy::FakeTtlOob
            | DesyncStrategy::FakeTtl3TlsRecOob
            | DesyncStrategy::TlsRecMicroSniOob
            | DesyncStrategy::EarlyTwoOob
            | DesyncStrategy::DisorderEarlyTwoOob
    )
}

/// Returns true when the strategy requires splitting a TLS ClientHello across multiple records.
pub fn strategy_uses_tls_record_split(strategy: DesyncStrategy) -> bool {
    matches!(
        strategy,
        DesyncStrategy::EarlyTwo
            | DesyncStrategy::EarlyFour
            | DesyncStrategy::EarlyName
            | DesyncStrategy::EarlyTwoPaced
            | DesyncStrategy::EarlyFourPaced
            | DesyncStrategy::EarlyNamePaced
            | DesyncStrategy::EarlyTwoHold
            | DesyncStrategy::EarlyNameHold
            | DesyncStrategy::EarlyTwoOob
            | DesyncStrategy::DisorderEarlyTwoOob
            | DesyncStrategy::TlsRecMicro16
            | DesyncStrategy::TlsRecMicro8
            | DesyncStrategy::TlsRecRandMicro
            | DesyncStrategy::TlsRecMicroSniOob
            | DesyncStrategy::TlsRecSniSplitHold
            | DesyncStrategy::FakeTtlEarlyName
            | DesyncStrategy::FakeTtlMicroSni
            | DesyncStrategy::FakeTtlTlsRec
            | DesyncStrategy::FakeTtl3TlsRecOob
            | DesyncStrategy::HybridTlsRecOob
            | DesyncStrategy::HybridWinClampOob
            | DesyncStrategy::HybridDisorderMultiTlsRec
            | DesyncStrategy::Disorder1TlsRecSni
            | DesyncStrategy::TlsRecVerFuzzSni
            | DesyncStrategy::StmsTinySplit
            | DesyncStrategy::WinClampMssDisorder
            | DesyncStrategy::MultiSplitSniTlsRec
            | DesyncStrategy::OobTlsRec
            | DesyncStrategy::DisorderTlsRec
            | DesyncStrategy::DisOobTlsRec
    )
}

/// Builds a randomized TLS 1.3 decoy ClientHello (`ya.ru` SNI) padded or trimmed to `exact_len`.
pub fn build_fake_tls_client_hello(exact_len: usize) -> Vec<u8> {
    if exact_len == 0 {
        return Vec::new();
    }
    let host = b"ya.ru";
    let sni_list_len = 3 + host.len(); // 8
    let sni_ext_payload = 2 + sni_list_len; // 10 (total SNI ext = 14)
    let sv_ext_total = 9usize; // supported_versions 0x002b: 4 + 5 bytes
    let base_body = 43usize + 4 + sni_ext_payload + sv_ext_total; // 66
    let min_full_len = 9 + base_body; // 75 bytes

    let mut random_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut random_bytes);

    if exact_len >= min_full_len {
        let mut extra = exact_len - min_full_len;
        let ec_ext_total = if extra >= 6 {
            extra -= 6;
            6usize
        } else {
            0usize
        };
        let (sid_len, pad_ext_total) = if extra >= 4 {
            (0usize, extra)
        } else {
            (extra, 0usize)
        };
        let exts_len = 4 + sni_ext_payload + sv_ext_total + ec_ext_total + pad_ext_total;
        let hs_len = 2 + 32 + 1 + sid_len + 4 + 2 + 2 + exts_len;
        let rec_len = 4 + hs_len;

        let mut out = Vec::with_capacity(exact_len);
        out.extend_from_slice(&[0x16, 0x03, 0x01]);
        out.extend_from_slice(&((rec_len as u16).min(16_384)).to_be_bytes());
        out.push(0x01); // ClientHello
        out.push(((hs_len >> 16) & 0xff) as u8);
        out.push(((hs_len >> 8) & 0xff) as u8);
        out.push((hs_len & 0xff) as u8);
        out.extend_from_slice(&[0x03, 0x03]); // legacy TLS 1.2
        out.extend_from_slice(&random_bytes);
        out.push(sid_len as u8);
        out.resize(out.len() + sid_len, 0x00);
        out.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        out.extend_from_slice(&[0x01, 0x00]); // null compression
        out.extend_from_slice(&(exts_len as u16).to_be_bytes());
        out.extend_from_slice(&0x0000u16.to_be_bytes()); // SNI
        out.extend_from_slice(&(sni_ext_payload as u16).to_be_bytes());
        out.extend_from_slice(&(sni_list_len as u16).to_be_bytes());
        out.push(0x00);
        out.extend_from_slice(&(host.len() as u16).to_be_bytes());
        out.extend_from_slice(host);
        out.extend_from_slice(&[0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03]);
        if ec_ext_total > 0 {
            out.extend_from_slice(&[0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]);
        }
        if pad_ext_total >= 4 {
            let inner_pad = pad_ext_total - 4;
            out.extend_from_slice(&0x0015u16.to_be_bytes()); // padding extension
            out.extend_from_slice(&(inner_pad as u16).to_be_bytes());
            out.resize(out.len() + inner_pad, 0x00);
        }
        return out;
    }

    let mut out = Vec::with_capacity(exact_len);
    out.extend_from_slice(&[0x16, 0x03, 0x01]);
    let rec_len = exact_len.saturating_sub(5) as u16;
    if exact_len >= 5 {
        out.extend_from_slice(&rec_len.to_be_bytes());
    }
    if exact_len >= 9 {
        let hs_len = exact_len - 9;
        out.push(0x01);
        out.push(((hs_len >> 16) & 0xff) as u8);
        out.push(((hs_len >> 8) & 0xff) as u8);
        out.push((hs_len & 0xff) as u8);
    }
    let mut tail = Vec::with_capacity(64);
    tail.extend_from_slice(&[0x03, 0x03]);
    tail.extend_from_slice(&random_bytes[..16]);
    tail.extend_from_slice(host);
    for b in tail {
        if out.len() >= exact_len {
            break;
        }
        out.push(b);
    }
    out.resize(exact_len, 0x00);
    out
}

/// Builds benign ASCII decoy hostname bytes of exact length for `HostFakeSplit` mid-SNI overlap.
pub fn build_fake_sni_slice(exact_len: usize) -> Vec<u8> {
    const PATTERN: &[u8] = b"ya.ru.vk.com.";
    (0..exact_len).map(|i| PATTERN[i % PATTERN.len()]).collect()
}

fn strategy_preferred_ttl(strategy: DesyncStrategy) -> Option<u32> {
    match strategy {
        DesyncStrategy::Ttl2DisorderMss => Some(2),
        DesyncStrategy::Ttl3DisorderOob => Some(3),
        DesyncStrategy::RawDisorderSni
        | DesyncStrategy::DisorderTlsRec
        | DesyncStrategy::DisOobTlsRec
        | DesyncStrategy::HybridDisorderMultiTlsRec => Some(1),
        _ => None,
    }
}

// Record boundaries and socket write boundaries are separate parameters. Never
// reinterpret a second record, coalesced application bytes or incomplete input.
fn early_records(payload: &[u8], strategy: DesyncStrategy) -> Option<(Vec<Vec<u8>>, bool)> {
    use DesyncStrategy::*;
    let (first, before_name, paced) = match strategy {
        EarlyTwo | EarlyTwoPaced | EarlyTwoHold | EarlyTwoOob | DisorderEarlyTwoOob => (
            2,
            matches!(strategy, DisorderEarlyTwoOob),
            !matches!(strategy, EarlyTwo),
        ),
        EarlyFour | EarlyFourPaced => (4, false, strategy == EarlyFourPaced),
        EarlyName | EarlyNamePaced | EarlyNameHold | FakeTtlEarlyName => {
            (2, true, !matches!(strategy, EarlyName))
        }
        _ => return None,
    };
    let end = tls_client_hello_expected_len(payload)?;
    let hello = payload.get(5..end)?;
    if hello.len() < 5
        || hello[0] != 1
        || 4 + u32::from_be_bytes([0, hello[1], hello[2], hello[3]]) as usize != hello.len()
    {
        return None;
    }
    let second = if before_name {
        find_tls_sni_bounds(hello)?.0
    } else {
        hello.len()
    };
    let mut records = Vec::with_capacity(3);
    let mut start = 0;
    for cut in [first, second, hello.len()] {
        if cut == start {
            continue;
        }
        let part = hello.get(start..cut)?;
        let mut record = Vec::with_capacity(part.len() + 5);
        record.extend_from_slice(&payload[..3]);
        record.extend_from_slice(&(part.len() as u16).to_be_bytes());
        record.extend_from_slice(part);
        records.push(record);
        start = cut;
    }
    records.last_mut()?.extend_from_slice(&payload[end..]);
    if !paced {
        records = vec![records.concat()];
    }
    Some((records, paced))
}

/// Slices a single TLS ClientHello handshake record into up to `max_records` valid TLS records
/// of roughly `chunk_bytes` each (the last record keeps the remainder plus any trailing bytes),
/// preserving the exact TLS handshake transcript byte-for-byte.
pub fn split_tls_client_hello_micro_records(
    payload: &[u8],
    chunk_bytes: usize,
    max_records: usize,
) -> Option<Vec<Vec<u8>>> {
    let end = tls_client_hello_expected_len(payload)?;
    let hello = payload.get(5..end)?;
    if hello.len() < 8
        || hello[0] != 1
        || 4 + u32::from_be_bytes([0, hello[1], hello[2], hello[3]]) as usize != hello.len()
        || chunk_bytes == 0
        || max_records < 2
    {
        return None;
    }
    let mut records = Vec::with_capacity(max_records);
    let mut pos = 0usize;
    while pos < hello.len() {
        let rem_records = max_records.saturating_sub(records.len());
        let next = if rem_records <= 1 {
            hello.len()
        } else {
            (pos + chunk_bytes).min(hello.len())
        };
        let slice = &hello[pos..next];
        let is_last = next == hello.len();
        let trailing = if is_last { &payload[end..] } else { &[] };
        let mut rec = Vec::with_capacity(5 + slice.len() + trailing.len());
        rec.extend_from_slice(&payload[..3]);
        rec.extend_from_slice(&(slice.len() as u16).to_be_bytes());
        rec.extend_from_slice(slice);
        rec.extend_from_slice(trailing);
        records.push(rec);
        pos = next;
    }
    (records.len() >= 2).then_some(records)
}

/// Slices a TLS ClientHello into variable-length valid TLS records (`6..=22` bytes) using a
/// deterministic jittered sequence to reduce fixed-record-length ML/heuristic fingerprints.
pub fn split_tls_client_hello_jitter_records(
    payload: &[u8],
    max_records: usize,
) -> Option<Vec<Vec<u8>>> {
    let end = tls_client_hello_expected_len(payload)?;
    let hello = payload.get(5..end)?;
    if hello.len() < 16
        || hello[0] != 1
        || 4 + u32::from_be_bytes([0, hello[1], hello[2], hello[3]]) as usize != hello.len()
        || max_records < 2
    {
        return None;
    }
    const JITTER_SIZES: [usize; 10] = [7, 13, 6, 19, 9, 15, 11, 22, 8, 17];
    let mut records = Vec::with_capacity(max_records);
    let mut pos = 0usize;
    let mut step_idx = 0usize;
    while pos < hello.len() {
        let rem = max_records.saturating_sub(records.len());
        let step = JITTER_SIZES[step_idx % JITTER_SIZES.len()];
        step_idx += 1;
        let next = if rem <= 1 {
            hello.len()
        } else {
            (pos + step).min(hello.len())
        };
        let slice = &hello[pos..next];
        let trailing = if next == hello.len() {
            &payload[end..]
        } else {
            &[]
        };
        let mut rec = Vec::with_capacity(5 + slice.len() + trailing.len());
        rec.extend_from_slice(&payload[..3]);
        rec.extend_from_slice(&(slice.len() as u16).to_be_bytes());
        rec.extend_from_slice(slice);
        rec.extend_from_slice(trailing);
        records.push(rec);
        pos = next;
    }
    (records.len() >= 2).then_some(records)
}

/// Splits a TLS ClientHello into 4 valid TLS records cutting directly at the midpoint of the
/// SNI hostname so both single-record parsers and short reassembly windows miss the name.
pub fn split_tls_client_hello_sni_mid_records(payload: &[u8]) -> Option<Vec<Vec<u8>>> {
    let end = tls_client_hello_expected_len(payload)?;
    let hello = payload.get(5..end)?;
    if hello.len() < 12
        || hello[0] != 1
        || 4 + u32::from_be_bytes([0, hello[1], hello[2], hello[3]]) as usize != hello.len()
    {
        return None;
    }
    let (sni_start, sni_mid, sni_end) = find_tls_sni_bounds(hello)?;
    if sni_start == 0 || sni_mid <= sni_start || sni_end <= sni_mid || sni_end > hello.len() {
        return None;
    }
    let mut cuts = vec![2.min(sni_start), sni_mid, sni_end];
    if sni_end < hello.len() {
        cuts.push(hello.len());
    }
    let mut records = Vec::with_capacity(cuts.len());
    let mut prev = 0usize;
    for cut in cuts {
        if cut <= prev {
            continue;
        }
        let slice = &hello[prev..cut];
        let mut rec = Vec::with_capacity(5 + slice.len());
        rec.extend_from_slice(&payload[..3]);
        rec.extend_from_slice(&(slice.len() as u16).to_be_bytes());
        rec.extend_from_slice(slice);
        records.push(rec);
        prev = cut;
    }
    records.last_mut()?.extend_from_slice(&payload[end..]);
    (records.len() >= 3).then_some(records)
}

/// Builds plain HTTP chunks with mixed-case `Host:` and 2-byte micro-splits across the hostname.
pub fn build_http_host_micro_chunks(data: &[u8]) -> Option<Vec<Vec<u8>>> {
    let (head_prefix, tail) = split_http_host_request(data, true)?;
    let mut chunks = Vec::with_capacity(8);
    if head_prefix.len() <= 2 {
        chunks.push(head_prefix);
    } else {
        let mut pos = 0usize;
        let head_start = head_prefix.len().saturating_sub(8);
        if head_start > 0 {
            chunks.push(head_prefix[..head_start].to_vec());
            pos = head_start;
        }
        while pos < head_prefix.len() {
            let next = (pos + 2).min(head_prefix.len());
            chunks.push(head_prefix[pos..next].to_vec());
            pos = next;
        }
    }
    let micro_tail = tail.len().min(6);
    let mut tpos = 0usize;
    while tpos < micro_tail {
        let next = (tpos + 2).min(micro_tail);
        chunks.push(tail[tpos..next].to_vec());
        tpos = next;
    }
    if micro_tail < tail.len() {
        chunks.push(tail[micro_tail..].to_vec());
    }
    (chunks.len() >= 2).then_some(chunks)
}

/// Builds TLS records where the pre-SNI prefix is kept compact, the SNI hostname itself is
/// sliced into 4-byte valid TLS records, and the trailing suffix closes the ClientHello.
pub fn build_tls_micro_sni_records(payload: &[u8]) -> Option<(Vec<Vec<u8>>, usize)> {
    let end = tls_client_hello_expected_len(payload)?;
    let hello = payload.get(5..end)?;
    if hello.len() < 12
        || hello[0] != 1
        || 4 + u32::from_be_bytes([0, hello[1], hello[2], hello[3]]) as usize != hello.len()
    {
        return None;
    }
    let (sni_start, _, sni_end) = find_tls_sni_bounds(hello)?;
    if sni_start == 0 || sni_end <= sni_start || sni_end > hello.len() {
        return None;
    }
    let mut cuts: Vec<usize> = Vec::with_capacity(12);
    cuts.push(sni_start.min(2));
    if sni_start > 2 {
        cuts.push(sni_start);
    }
    let oob_idx = cuts.len().saturating_sub(1);
    let mut p = sni_start;
    while p < sni_end {
        let next = (p + 4).min(sni_end);
        cuts.push(next);
        p = next;
    }
    if sni_end < hello.len() {
        cuts.push(hello.len());
    }
    let mut records = Vec::with_capacity(cuts.len());
    let mut prev = 0usize;
    for cut in cuts {
        if cut <= prev {
            continue;
        }
        let slice = &hello[prev..cut];
        let mut rec = Vec::with_capacity(5 + slice.len());
        rec.extend_from_slice(&payload[..3]);
        rec.extend_from_slice(&(slice.len() as u16).to_be_bytes());
        rec.extend_from_slice(slice);
        records.push(rec);
        prev = cut;
    }
    records.last_mut()?.extend_from_slice(&payload[end..]);
    let len = records.len();
    (len >= 3).then_some((records, oob_idx.min(len.saturating_sub(2))))
}

fn build_desync_chunks(
    payload: &[u8],
    profile: &LocalCompatProfile,
    strategy: DesyncStrategy,
) -> VecDeque<DesyncChunk> {
    let extra_delay = Duration::from_millis(u64::from(profile.split_delay_ms.min(50)));
    let step_delay = extra_delay.max(Duration::from_millis(2));
    let fallback_pos = profile.tcp_split_pos.unwrap_or(5).max(2);
    let mut chunks = VecDeque::with_capacity(12);

    // WhatsApp Noise_XX / ED edge handshake is strict binary framing: never corrupt with OOB/TTL/split.
    if is_whatsapp_noise_handshake(payload) {
        chunks.push_back(DesyncChunk {
            data: payload.to_vec(),
            ttl: None,
            use_oob: false,
            use_fake_tls_ttl: None,
            pause_after: Duration::ZERO,
        });
        return chunks;
    }

    let push_oob =
        |q: &mut VecDeque<DesyncChunk>, data: &[u8], ttl: Option<u32>, pause: Duration| {
            let mut with_oob = Vec::with_capacity(data.len() + 1);
            with_oob.extend_from_slice(data);
            with_oob.push(b'a');
            q.push_back(DesyncChunk {
                data: with_oob,
                ttl,
                use_oob: true,
                use_fake_tls_ttl: None,
                pause_after: pause,
            });
        };

    // 1. Specialized multi-record & author TLS ClientHello strategies
    match strategy {
        DesyncStrategy::EarlyTwo
        | DesyncStrategy::EarlyFour
        | DesyncStrategy::EarlyName
        | DesyncStrategy::EarlyTwoPaced
        | DesyncStrategy::EarlyFourPaced
        | DesyncStrategy::EarlyNamePaced => {
            if profile.tls_record_split {
                if let Some((records, paced)) = early_records(payload, strategy) {
                    let count = records.len();
                    for (index, data) in records.into_iter().enumerate() {
                        chunks.push_back(DesyncChunk {
                            data,
                            ttl: None,
                            use_oob: false,
                            use_fake_tls_ttl: None,
                            pause_after: if paced && index + 1 < count {
                                step_delay
                            } else {
                                Duration::ZERO
                            },
                        });
                    }
                    return chunks;
                }
            }
        }
        DesyncStrategy::EarlyTwoOob | DesyncStrategy::DisorderEarlyTwoOob => {
            if profile.tls_record_split {
                if let Some((records, _)) = early_records(payload, strategy) {
                    let count = records.len();
                    let disorder = strategy == DesyncStrategy::DisorderEarlyTwoOob;
                    for (index, data) in records.into_iter().enumerate() {
                        let pause = if index + 1 < count {
                            step_delay
                        } else {
                            Duration::ZERO
                        };
                        if index == 0 {
                            push_oob(&mut chunks, &data, disorder.then_some(1), pause);
                        } else {
                            chunks.push_back(DesyncChunk {
                                data,
                                ttl: None,
                                use_oob: false,
                                use_fake_tls_ttl: None,
                                pause_after: pause,
                            });
                        }
                    }
                    return chunks;
                }
            }
        }
        DesyncStrategy::TlsRecMicro8 => {
            if profile.tls_record_split {
                if let Some(records) = split_tls_client_hello_micro_records(payload, 8, 24) {
                    let count = records.len();
                    for (index, data) in records.into_iter().enumerate() {
                        chunks.push_back(DesyncChunk {
                            data,
                            ttl: None,
                            use_oob: false,
                            use_fake_tls_ttl: None,
                            pause_after: if index + 1 < count {
                                step_delay
                            } else {
                                Duration::ZERO
                            },
                        });
                    }
                    return chunks;
                }
            }
        }
        DesyncStrategy::TlsRecRandMicro => {
            if profile.tls_record_split {
                if let Some(records) = split_tls_client_hello_jitter_records(payload, 20) {
                    let count = records.len();
                    for (index, data) in records.into_iter().enumerate() {
                        let jitter_ms = u64::from(2 + ((index as u8 * 3) % 7));
                        chunks.push_back(DesyncChunk {
                            data,
                            ttl: None,
                            use_oob: false,
                            use_fake_tls_ttl: None,
                            pause_after: if index + 1 < count {
                                Duration::from_millis(jitter_ms)
                            } else {
                                Duration::ZERO
                            },
                        });
                    }
                    return chunks;
                }
            }
        }
        DesyncStrategy::TlsRecSniSplitHold => {
            if profile.tls_record_split {
                if let Some(records) = split_tls_client_hello_sni_mid_records(payload) {
                    let count = records.len();
                    for (index, data) in records.into_iter().enumerate() {
                        let pause = if index == 1 {
                            Duration::from_millis(90)
                        } else if index + 1 < count {
                            step_delay
                        } else {
                            Duration::ZERO
                        };
                        chunks.push_back(DesyncChunk {
                            data,
                            ttl: None,
                            use_oob: false,
                            use_fake_tls_ttl: None,
                            pause_after: pause,
                        });
                    }
                    return chunks;
                }
            }
        }
        DesyncStrategy::FakeTtlMicroSni => {
            if profile.tls_record_split {
                if let Some((records, oob_idx)) = build_tls_micro_sni_records(payload) {
                    let fake_ttl = u32::from(profile.fake_ttl.clamp(2, 4));
                    let count = records.len();
                    for (index, data) in records.into_iter().enumerate() {
                        chunks.push_back(DesyncChunk {
                            data,
                            ttl: None,
                            use_oob: false,
                            use_fake_tls_ttl: (index == oob_idx)
                                .then_some((fake_ttl, FakePayloadKind::FullTlsHello)),
                            pause_after: if index == oob_idx {
                                Duration::from_millis(4)
                            } else if index + 1 < count {
                                step_delay
                            } else {
                                Duration::ZERO
                            },
                        });
                    }
                    return chunks;
                }
            }
        }
        DesyncStrategy::StmsTinySplit => {
            if profile.tls_record_split {
                if let Some(records) = split_tls_client_hello_multi_record(payload, 3, false) {
                    let total = records.len();
                    for (idx, r) in records.into_iter().enumerate() {
                        if idx == 0 && r.len() >= 5 {
                            chunks.push_back(DesyncChunk {
                                data: r[..1].to_vec(),
                                ttl: None,
                                use_oob: false,
                                use_fake_tls_ttl: None,
                                pause_after: Duration::from_millis(4),
                            });
                            chunks.push_back(DesyncChunk {
                                data: r[1..4].to_vec(),
                                ttl: None,
                                use_oob: false,
                                use_fake_tls_ttl: None,
                                pause_after: Duration::from_millis(6),
                            });
                            chunks.push_back(DesyncChunk {
                                data: r[4..].to_vec(),
                                ttl: None,
                                use_oob: false,
                                use_fake_tls_ttl: None,
                                pause_after: Duration::from_millis(8),
                            });
                        } else {
                            chunks.push_back(DesyncChunk {
                                data: r,
                                ttl: None,
                                use_oob: false,
                                use_fake_tls_ttl: None,
                                pause_after: if idx + 1 < total {
                                    Duration::from_millis(5)
                                } else {
                                    Duration::ZERO
                                },
                            });
                        }
                    }
                    return chunks;
                }
            }
        }
        DesyncStrategy::HttpHostMicroSplit => {
            if let Some(pieces) = build_http_host_micro_chunks(payload) {
                let total = pieces.len();
                for (idx, piece) in pieces.into_iter().enumerate() {
                    chunks.push_back(DesyncChunk {
                        data: piece,
                        ttl: None,
                        use_oob: false,
                        use_fake_tls_ttl: None,
                        pause_after: if idx + 1 < total {
                            Duration::from_millis(4)
                        } else {
                            Duration::ZERO
                        },
                    });
                }
                return chunks;
            }
            if let Some(owned) = build_raw_multi_split_sni_chunks(payload, fallback_pos) {
                let total = owned.len();
                for (idx, piece) in owned.into_iter().enumerate() {
                    chunks.push_back(DesyncChunk {
                        data: piece,
                        ttl: None,
                        use_oob: false,
                        use_fake_tls_ttl: None,
                        pause_after: if idx + 1 < total {
                            Duration::from_millis(4)
                        } else {
                            Duration::ZERO
                        },
                    });
                }
                return chunks;
            }
        }
        DesyncStrategy::EarlyTwoHold | DesyncStrategy::EarlyNameHold => {
            if profile.tls_record_split {
                if let Some((records, _)) = early_records(payload, strategy) {
                    let count = records.len();
                    let hold = if strategy == DesyncStrategy::EarlyTwoHold {
                        Duration::from_millis(85)
                    } else {
                        Duration::from_millis(75)
                    };
                    for (index, data) in records.into_iter().enumerate() {
                        let is_hold_boundary = (strategy == DesyncStrategy::EarlyTwoHold
                            && index == 0)
                            || (strategy == DesyncStrategy::EarlyNameHold
                                && count >= 3
                                && index + 2 == count);
                        let pause_after = if is_hold_boundary {
                            hold
                        } else if index + 1 < count {
                            step_delay
                        } else {
                            Duration::ZERO
                        };
                        chunks.push_back(DesyncChunk {
                            data,
                            ttl: None,
                            use_oob: false,
                            use_fake_tls_ttl: None,
                            pause_after,
                        });
                    }
                    return chunks;
                }
            }
        }
        DesyncStrategy::FakeTtlEarlyName => {
            if profile.tls_record_split {
                if let Some((records, _)) = early_records(payload, strategy) {
                    let fake_ttl = u32::from(profile.fake_ttl.clamp(2, 4));
                    let count = records.len();
                    let fake_idx = count.saturating_sub(1).min(1);
                    for (index, data) in records.into_iter().enumerate() {
                        chunks.push_back(DesyncChunk {
                            data,
                            ttl: None,
                            use_oob: false,
                            use_fake_tls_ttl: (index == fake_idx)
                                .then_some((fake_ttl, FakePayloadKind::FullTlsHello)),
                            pause_after: if index == fake_idx {
                                Duration::from_millis(4)
                            } else if index + 1 < count {
                                step_delay
                            } else {
                                Duration::ZERO
                            },
                        });
                    }
                    return chunks;
                }
            }
        }
        DesyncStrategy::TlsRecMicro16 => {
            if profile.tls_record_split {
                if let Some(records) = split_tls_client_hello_micro_records(payload, 16, 16) {
                    let count = records.len();
                    for (index, data) in records.into_iter().enumerate() {
                        chunks.push_back(DesyncChunk {
                            data,
                            ttl: None,
                            use_oob: false,
                            use_fake_tls_ttl: None,
                            pause_after: if index + 1 < count {
                                step_delay
                            } else {
                                Duration::ZERO
                            },
                        });
                    }
                    return chunks;
                }
            }
        }
        DesyncStrategy::TlsRecMicroSniOob => {
            if profile.tls_record_split {
                if let Some((records, oob_idx)) = build_tls_micro_sni_records(payload) {
                    let count = records.len();
                    for (index, data) in records.into_iter().enumerate() {
                        let pause = if index + 1 < count {
                            step_delay
                        } else {
                            Duration::ZERO
                        };
                        if index == oob_idx {
                            push_oob(&mut chunks, &data, None, pause);
                        } else {
                            chunks.push_back(DesyncChunk {
                                data,
                                ttl: None,
                                use_oob: false,
                                use_fake_tls_ttl: None,
                                pause_after: pause,
                            });
                        }
                    }
                    return chunks;
                }
            }
        }
        DesyncStrategy::DisorderSniHold => {
            if let Some(exp) =
                tls_client_hello_expected_len(payload).filter(|&e| e <= payload.len())
            {
                if let Some((_, sni_mid, _)) = find_tls_sni_bounds(&payload[5..exp]) {
                    let wire_cut = (5 + sni_mid).clamp(2, payload.len().saturating_sub(1));
                    chunks.push_back(DesyncChunk {
                        data: payload[..1].to_vec(),
                        ttl: Some(1),
                        use_oob: false,
                        use_fake_tls_ttl: None,
                        pause_after: Duration::from_millis(3),
                    });
                    chunks.push_back(DesyncChunk {
                        data: payload[1..wire_cut].to_vec(),
                        ttl: None,
                        use_oob: false,
                        use_fake_tls_ttl: None,
                        pause_after: Duration::from_millis(80),
                    });
                    chunks.push_back(DesyncChunk {
                        data: payload[wire_cut..].to_vec(),
                        ttl: None,
                        use_oob: false,
                        use_fake_tls_ttl: None,
                        pause_after: Duration::ZERO,
                    });
                    return chunks;
                }
            }
        }
        DesyncStrategy::HybridTlsRecOob | DesyncStrategy::HybridWinClampOob => {
            if profile.tls_record_split {
                if let Some(recs) = split_tls_client_hello_multi_record(payload, 3, false) {
                    let total = recs.len();
                    for (idx, r) in recs.into_iter().enumerate() {
                        let pause = if idx + 1 < total {
                            step_delay
                        } else {
                            Duration::ZERO
                        };
                        if idx == 0 {
                            push_oob(&mut chunks, &r, None, pause);
                        } else {
                            chunks.push_back(DesyncChunk {
                                data: r,
                                ttl: None,
                                use_oob: false,
                                use_fake_tls_ttl: None,
                                pause_after: pause,
                            });
                        }
                    }
                    return chunks;
                }
            }
        }
        DesyncStrategy::HybridDisorderMultiTlsRec => {
            if profile.tls_record_split {
                if let Some(recs) = split_tls_client_hello_multi_record(payload, 3, false) {
                    let total = recs.len();
                    for (idx, r) in recs.into_iter().enumerate() {
                        chunks.push_back(DesyncChunk {
                            data: r,
                            ttl: if idx == 0 { Some(1) } else { None },
                            use_oob: false,
                            use_fake_tls_ttl: None,
                            pause_after: if idx + 1 < total {
                                step_delay
                            } else {
                                Duration::ZERO
                            },
                        });
                    }
                    return chunks;
                }
            }
        }
        DesyncStrategy::TlsRecVerFuzzSni => {
            if profile.tls_record_split {
                if let Some(recs) = split_tls_client_hello_multi_record(payload, 4, true) {
                    let total = recs.len();
                    for (idx, r) in recs.into_iter().enumerate() {
                        if idx == 0 && r.len() > 2 {
                            chunks.push_back(DesyncChunk {
                                data: r[..1].to_vec(),
                                ttl: None,
                                use_oob: false,
                                use_fake_tls_ttl: None,
                                pause_after: step_delay,
                            });
                            chunks.push_back(DesyncChunk {
                                data: r[1..].to_vec(),
                                ttl: None,
                                use_oob: false,
                                use_fake_tls_ttl: None,
                                pause_after: if idx + 1 < total {
                                    step_delay
                                } else {
                                    Duration::ZERO
                                },
                            });
                        } else {
                            chunks.push_back(DesyncChunk {
                                data: r,
                                ttl: None,
                                use_oob: false,
                                use_fake_tls_ttl: None,
                                pause_after: if idx + 1 < total {
                                    step_delay
                                } else {
                                    Duration::ZERO
                                },
                            });
                        }
                    }
                    return chunks;
                }
            }
        }
        DesyncStrategy::SniMicroLadder => {
            if let Some(rungs) = build_sni_micro_ladder_chunks(payload) {
                let total = rungs.len();
                for (idx, piece) in rungs.into_iter().enumerate() {
                    chunks.push_back(DesyncChunk {
                        data: piece,
                        ttl: None,
                        use_oob: false,
                        use_fake_tls_ttl: None,
                        pause_after: if idx + 1 < total {
                            step_delay
                        } else {
                            Duration::ZERO
                        },
                    });
                }
                return chunks;
            }
        }
        DesyncStrategy::OobMultiSplit => {
            if let Some(exp) =
                tls_client_hello_expected_len(payload).filter(|&e| e <= payload.len())
            {
                if let Some((_, sni_mid, sni_end)) = find_tls_sni_bounds(&payload[5..exp]) {
                    let wire_mid = (5 + sni_mid).clamp(2, payload.len().saturating_sub(2));
                    let wire_end = (5 + sni_end.saturating_sub(1))
                        .clamp(wire_mid, payload.len().saturating_sub(1));
                    chunks.push_back(DesyncChunk {
                        data: payload[..1].to_vec(),
                        ttl: None,
                        use_oob: false,
                        use_fake_tls_ttl: None,
                        pause_after: step_delay,
                    });
                    push_oob(
                        &mut chunks,
                        &payload[1..wire_mid],
                        None,
                        Duration::from_millis(3),
                    );
                    if wire_end > wire_mid {
                        chunks.push_back(DesyncChunk {
                            data: payload[wire_mid..wire_end].to_vec(),
                            ttl: None,
                            use_oob: false,
                            use_fake_tls_ttl: None,
                            pause_after: step_delay,
                        });
                        chunks.push_back(DesyncChunk {
                            data: payload[wire_end..].to_vec(),
                            ttl: None,
                            use_oob: false,
                            use_fake_tls_ttl: None,
                            pause_after: Duration::ZERO,
                        });
                    } else {
                        chunks.push_back(DesyncChunk {
                            data: payload[wire_mid..].to_vec(),
                            ttl: None,
                            use_oob: false,
                            use_fake_tls_ttl: None,
                            pause_after: Duration::ZERO,
                        });
                    }
                    return chunks;
                }
            }
        }
        DesyncStrategy::RawMultiSplitSni => {
            if let Some(owned) = build_raw_multi_split_sni_chunks(payload, fallback_pos) {
                let total = owned.len();
                for (idx, piece) in owned.into_iter().enumerate() {
                    chunks.push_back(DesyncChunk {
                        data: piece,
                        ttl: None,
                        use_oob: false,
                        use_fake_tls_ttl: None,
                        pause_after: if idx + 1 < total {
                            step_delay
                        } else {
                            Duration::ZERO
                        },
                    });
                }
                return chunks;
            }
        }
        DesyncStrategy::Split1OobSni => {
            if let Some(exp) =
                tls_client_hello_expected_len(payload).filter(|&e| e <= payload.len())
            {
                if let Some((sni_start, _, _)) = find_tls_sni_bounds(&payload[5..exp]) {
                    let wire_cut = (5 + sni_start + 1).clamp(2, payload.len().saturating_sub(1));
                    chunks.push_back(DesyncChunk {
                        data: payload[..1].to_vec(),
                        ttl: None,
                        use_oob: false,
                        use_fake_tls_ttl: None,
                        pause_after: step_delay,
                    });
                    push_oob(&mut chunks, &payload[1..wire_cut], None, step_delay);
                    chunks.push_back(DesyncChunk {
                        data: payload[wire_cut..].to_vec(),
                        ttl: None,
                        use_oob: false,
                        use_fake_tls_ttl: None,
                        pause_after: Duration::ZERO,
                    });
                    return chunks;
                }
            }
        }
        DesyncStrategy::OobPos1 => {
            let allow_raw_oob_pos1 =
                !(profile.http_host_mix && split_http_host_request(payload, false).is_some());
            if allow_raw_oob_pos1 && payload.len() >= 2 {
                push_oob(&mut chunks, &payload[..1], None, step_delay);
                chunks.push_back(DesyncChunk {
                    data: payload[1..].to_vec(),
                    ttl: None,
                    use_oob: false,
                    use_fake_tls_ttl: None,
                    pause_after: Duration::ZERO,
                });
                return chunks;
            }
        }
        DesyncStrategy::FakeTtlTlsRec => {
            if profile.tls_record_split {
                if let Some(recs) = split_tls_client_hello_multi_record(payload, 4, false) {
                    let fake_ttl = u32::from(profile.fake_ttl.clamp(2, 5));
                    let mut pieces: Vec<Vec<u8>> = recs;
                    // Ensure at least 4 post-fake TCP segments so server sends >=3 DupACKs for Fast Retransmit.
                    if pieces.len() <= 4 {
                        if let Some(last) = pieces.pop() {
                            if last.len() >= 8 {
                                let mid = last.len() / 2;
                                pieces.push(last[..mid].to_vec());
                                pieces.push(last[mid..].to_vec());
                            } else {
                                pieces.push(last);
                            }
                        }
                    }
                    let total = pieces.len();
                    for (idx, r) in pieces.into_iter().enumerate() {
                        chunks.push_back(DesyncChunk {
                            data: r,
                            ttl: None,
                            use_oob: false,
                            use_fake_tls_ttl: (idx == 0)
                                .then_some((fake_ttl, FakePayloadKind::FullTlsHello)),
                            pause_after: if idx == 0 {
                                Duration::from_millis(4)
                            } else if idx + 1 < total {
                                Duration::from_millis(2)
                            } else {
                                Duration::ZERO
                            },
                        });
                    }
                    return chunks;
                }
            }
        }
        DesyncStrategy::FakeTtlOob => {
            if let Some(exp) =
                tls_client_hello_expected_len(payload).filter(|&e| e <= payload.len())
            {
                if let Some((sni_start, sni_mid, sni_end)) = find_tls_sni_bounds(&payload[5..exp]) {
                    let fake_ttl = u32::from(profile.fake_ttl.clamp(2, 4));
                    let c1 = (5 + sni_start + 1).clamp(2, payload.len().saturating_sub(3));
                    let c2 = (5 + sni_mid).clamp(c1 + 1, payload.len().saturating_sub(2));
                    let c3 = (5 + sni_end.saturating_sub(1))
                        .clamp(c2 + 1, payload.len().saturating_sub(1));
                    chunks.push_back(DesyncChunk {
                        data: payload[..c1].to_vec(),
                        ttl: None,
                        use_oob: false,
                        use_fake_tls_ttl: Some((fake_ttl, FakePayloadKind::FullTlsHello)),
                        pause_after: Duration::from_millis(4),
                    });
                    push_oob(
                        &mut chunks,
                        &payload[c1..c2],
                        None,
                        Duration::from_millis(2),
                    );
                    chunks.push_back(DesyncChunk {
                        data: payload[c2..c3].to_vec(),
                        ttl: None,
                        use_oob: false,
                        use_fake_tls_ttl: None,
                        pause_after: Duration::from_millis(2),
                    });
                    let tail = &payload[c3..];
                    if tail.len() >= 4 {
                        let half = tail.len() / 2;
                        chunks.push_back(DesyncChunk {
                            data: tail[..half].to_vec(),
                            ttl: None,
                            use_oob: false,
                            use_fake_tls_ttl: None,
                            pause_after: Duration::from_millis(2),
                        });
                        chunks.push_back(DesyncChunk {
                            data: tail[half..].to_vec(),
                            ttl: None,
                            use_oob: false,
                            use_fake_tls_ttl: None,
                            pause_after: Duration::ZERO,
                        });
                    } else {
                        chunks.push_back(DesyncChunk {
                            data: tail.to_vec(),
                            ttl: None,
                            use_oob: false,
                            use_fake_tls_ttl: None,
                            pause_after: Duration::ZERO,
                        });
                    }
                    return chunks;
                }
            }
        }
        DesyncStrategy::Split1DisorderSni => {
            if let Some(exp) =
                tls_client_hello_expected_len(payload).filter(|&e| e <= payload.len())
            {
                if let Some((sni_start, _, _)) = find_tls_sni_bounds(&payload[5..exp]) {
                    let wire_cut = (5 + sni_start + 2).clamp(2, payload.len().saturating_sub(1));
                    chunks.push_back(DesyncChunk {
                        data: payload[..1].to_vec(),
                        ttl: None,
                        use_oob: false,
                        use_fake_tls_ttl: None,
                        pause_after: Duration::from_millis(2),
                    });
                    chunks.push_back(DesyncChunk {
                        data: payload[1..wire_cut].to_vec(),
                        ttl: Some(1),
                        use_oob: false,
                        use_fake_tls_ttl: None,
                        pause_after: Duration::from_millis(3),
                    });
                    chunks.push_back(DesyncChunk {
                        data: payload[wire_cut..].to_vec(),
                        ttl: None,
                        use_oob: false,
                        use_fake_tls_ttl: None,
                        pause_after: Duration::ZERO,
                    });
                    return chunks;
                }
            }
        }
        DesyncStrategy::Disorder1TlsRecSni => {
            if profile.tls_record_split {
                if let Some(exp) =
                    tls_client_hello_expected_len(payload).filter(|&e| e <= payload.len())
                {
                    let offset = find_tls_sni_bounds(&payload[5..exp])
                        .map(|(s, _, _)| s + 1)
                        .unwrap_or(fallback_pos);
                    if let Some((r1, r2)) = split_tls_client_hello_record_at(payload, offset) {
                        if r1.len() >= 2 {
                            chunks.push_back(DesyncChunk {
                                data: r1[..1].to_vec(),
                                ttl: Some(1),
                                use_oob: false,
                                use_fake_tls_ttl: None,
                                pause_after: Duration::from_millis(3),
                            });
                            chunks.push_back(DesyncChunk {
                                data: r1[1..].to_vec(),
                                ttl: None,
                                use_oob: false,
                                use_fake_tls_ttl: None,
                                pause_after: Duration::from_millis(2),
                            });
                        } else {
                            chunks.push_back(DesyncChunk {
                                data: r1,
                                ttl: Some(1),
                                use_oob: false,
                                use_fake_tls_ttl: None,
                                pause_after: Duration::from_millis(3),
                            });
                        }
                        chunks.push_back(DesyncChunk {
                            data: r2,
                            ttl: None,
                            use_oob: false,
                            use_fake_tls_ttl: None,
                            pause_after: Duration::ZERO,
                        });
                        return chunks;
                    }
                }
            }
        }
        DesyncStrategy::MultiDisorderSni => {
            if let Some(exp) =
                tls_client_hello_expected_len(payload).filter(|&e| e <= payload.len())
            {
                if let Some((sni_start, sni_mid, _)) = find_tls_sni_bounds(&payload[5..exp]) {
                    let c1 = (5 + sni_start + 1).clamp(2, payload.len().saturating_sub(2));
                    let c2 = (5 + sni_mid).clamp(c1 + 1, payload.len().saturating_sub(1));
                    chunks.push_back(DesyncChunk {
                        data: payload[..1].to_vec(),
                        ttl: Some(1),
                        use_oob: false,
                        use_fake_tls_ttl: None,
                        pause_after: Duration::from_millis(3),
                    });
                    chunks.push_back(DesyncChunk {
                        data: payload[1..c1].to_vec(),
                        ttl: None,
                        use_oob: false,
                        use_fake_tls_ttl: None,
                        pause_after: Duration::from_millis(2),
                    });
                    chunks.push_back(DesyncChunk {
                        data: payload[c1..c2].to_vec(),
                        ttl: Some(1),
                        use_oob: false,
                        use_fake_tls_ttl: None,
                        pause_after: Duration::from_millis(3),
                    });
                    chunks.push_back(DesyncChunk {
                        data: payload[c2..].to_vec(),
                        ttl: None,
                        use_oob: false,
                        use_fake_tls_ttl: None,
                        pause_after: Duration::ZERO,
                    });
                    return chunks;
                }
            }
        }
        DesyncStrategy::HostFakeSplit => {
            if let Some(exp) =
                tls_client_hello_expected_len(payload).filter(|&e| e <= payload.len())
            {
                if let Some((sni_start, sni_mid, sni_end)) = find_tls_sni_bounds(&payload[5..exp]) {
                    let prefix_end = (5 + sni_start + 1).clamp(2, payload.len().saturating_sub(4));
                    let wire_sni_end = (5 + sni_end).clamp(prefix_end + 1, payload.len());
                    let wire_sni_mid = (5 + sni_mid).clamp(prefix_end + 1, wire_sni_end);
                    let fake_end = if payload.len().saturating_sub(wire_sni_end) >= 4 {
                        wire_sni_end
                    } else if payload.len().saturating_sub(wire_sni_mid) >= 4 {
                        wire_sni_mid
                    } else {
                        (prefix_end + 1).min(payload.len().saturating_sub(3))
                    };
                    if fake_end > prefix_end && fake_end < payload.len() {
                        chunks.push_back(DesyncChunk {
                            data: payload[..prefix_end].to_vec(),
                            ttl: None,
                            use_oob: false,
                            use_fake_tls_ttl: None,
                            pause_after: Duration::from_millis(2),
                        });
                        chunks.push_back(DesyncChunk {
                            data: payload[prefix_end..fake_end].to_vec(),
                            ttl: None,
                            use_oob: false,
                            use_fake_tls_ttl: Some((3, FakePayloadKind::MidSniDecoy)),
                            pause_after: Duration::from_millis(5),
                        });
                        let tail = &payload[fake_end..];
                        let parts = 4usize.min(tail.len());
                        let mut prev = 0usize;
                        for part_idx in 0..parts {
                            let next = if part_idx + 1 == parts {
                                tail.len()
                            } else {
                                ((part_idx + 1) * tail.len()) / parts
                            };
                            if next > prev {
                                chunks.push_back(DesyncChunk {
                                    data: tail[prev..next].to_vec(),
                                    ttl: None,
                                    use_oob: false,
                                    use_fake_tls_ttl: None,
                                    pause_after: if part_idx + 1 < parts {
                                        Duration::from_millis(2)
                                    } else {
                                        Duration::ZERO
                                    },
                                });
                                prev = next;
                            }
                        }
                        return chunks;
                    }
                }
            }
        }
        DesyncStrategy::FakeTtl3TlsRecOob => {
            if profile.tls_record_split {
                if let Some(recs) = split_tls_client_hello_multi_record(payload, 4, false) {
                    let mut pieces = recs;
                    if pieces.len() <= 4 {
                        if let Some(last) = pieces.pop() {
                            if last.len() >= 8 {
                                let mid = last.len() / 2;
                                pieces.push(last[..mid].to_vec());
                                pieces.push(last[mid..].to_vec());
                            } else {
                                pieces.push(last);
                            }
                        }
                    }
                    let total = pieces.len();
                    for (idx, r) in pieces.into_iter().enumerate() {
                        let pause = if idx == 0 {
                            Duration::from_millis(4)
                        } else if idx + 1 < total {
                            Duration::from_millis(2)
                        } else {
                            Duration::ZERO
                        };
                        if idx == 0 {
                            chunks.push_back(DesyncChunk {
                                data: r,
                                ttl: None,
                                use_oob: false,
                                use_fake_tls_ttl: Some((3, FakePayloadKind::FullTlsHello)),
                                pause_after: pause,
                            });
                        } else if idx == 1 {
                            push_oob(&mut chunks, &r, None, pause);
                        } else {
                            chunks.push_back(DesyncChunk {
                                data: r,
                                ttl: None,
                                use_oob: false,
                                use_fake_tls_ttl: None,
                                pause_after: pause,
                            });
                        }
                    }
                    return chunks;
                }
            }
        }
        DesyncStrategy::WinClampMssDisorder => {
            if profile.tls_record_split {
                if let Some(recs) = split_tls_client_hello_multi_record(payload, 3, false) {
                    let total = recs.len();
                    for (idx, r) in recs.into_iter().enumerate() {
                        chunks.push_back(DesyncChunk {
                            data: r,
                            ttl: if idx == 0 { Some(1) } else { None },
                            use_oob: false,
                            use_fake_tls_ttl: None,
                            pause_after: if idx == 0 {
                                Duration::from_millis(3)
                            } else if idx + 1 < total {
                                Duration::from_millis(2)
                            } else {
                                Duration::ZERO
                            },
                        });
                    }
                    return chunks;
                }
            }
        }
        DesyncStrategy::RawSplitSni
        | DesyncStrategy::MssSplitSni
        | DesyncStrategy::RawOobSni
        | DesyncStrategy::HybridMssOob
        | DesyncStrategy::RawDisorderSni
        | DesyncStrategy::Ttl2DisorderMss
        | DesyncStrategy::Ttl3DisorderOob => {
            if let Some(cut) = find_raw_tls_sni_split_offset(payload, fallback_pos) {
                let (p1, p2) = payload.split_at(cut);
                let ttl = strategy_preferred_ttl(strategy);
                if strategy_prefers_oob(strategy) {
                    let pause = if ttl.is_some() {
                        Duration::from_millis(3)
                    } else {
                        extra_delay.max(Duration::from_millis(2))
                    };
                    push_oob(&mut chunks, p1, ttl, pause);
                } else {
                    chunks.push_back(DesyncChunk {
                        data: p1.to_vec(),
                        ttl,
                        use_oob: false,
                        use_fake_tls_ttl: None,
                        pause_after: if strategy == DesyncStrategy::Ttl2DisorderMss {
                            Duration::from_millis(3)
                        } else {
                            step_delay
                        },
                    });
                }
                chunks.push_back(DesyncChunk {
                    data: p2.to_vec(),
                    ttl: None,
                    use_oob: false,
                    use_fake_tls_ttl: None,
                    pause_after: Duration::ZERO,
                });
                return chunks;
            }
        }
        DesyncStrategy::MultiSplitSniTlsRec
        | DesyncStrategy::DisorderTlsRec
        | DesyncStrategy::DisOobTlsRec
        | DesyncStrategy::OobTlsRec => {}
    }

    // 2. Classic 2-record TLS ClientHello strategies
    if profile.tls_record_split {
        if let Some((r1, r2)) = split_tls_client_hello_record(payload, fallback_pos) {
            let sni_bounds = tls_client_hello_expected_len(payload)
                .filter(|&exp| exp <= payload.len())
                .and_then(|exp| find_tls_sni_bounds(&payload[5..exp]));
            match strategy {
                DesyncStrategy::DisorderTlsRec | DesyncStrategy::RawDisorderSni => {
                    let cut = profile
                        .tcp_split_pos
                        .unwrap_or(2)
                        .clamp(1, r1.len().saturating_sub(1));
                    chunks.push_back(DesyncChunk {
                        data: r1[..cut].to_vec(),
                        ttl: Some(1),
                        use_oob: false,
                        use_fake_tls_ttl: None,
                        pause_after: step_delay,
                    });
                    if cut < r1.len() {
                        chunks.push_back(DesyncChunk {
                            data: r1[cut..].to_vec(),
                            ttl: None,
                            use_oob: false,
                            use_fake_tls_ttl: None,
                            pause_after: extra_delay,
                        });
                    }
                    chunks.push_back(DesyncChunk {
                        data: r2,
                        ttl: None,
                        use_oob: false,
                        use_fake_tls_ttl: None,
                        pause_after: Duration::ZERO,
                    });
                }
                DesyncStrategy::DisOobTlsRec | DesyncStrategy::Ttl3DisorderOob => {
                    let ttl = strategy_preferred_ttl(strategy).or(Some(1));
                    push_oob(&mut chunks, &r1, ttl, step_delay);
                    chunks.push_back(DesyncChunk {
                        data: r2,
                        ttl: None,
                        use_oob: false,
                        use_fake_tls_ttl: None,
                        pause_after: Duration::ZERO,
                    });
                }
                DesyncStrategy::OobTlsRec | DesyncStrategy::RawOobSni => {
                    push_oob(&mut chunks, &r1, None, extra_delay);
                    chunks.push_back(DesyncChunk {
                        data: r2,
                        ttl: None,
                        use_oob: false,
                        use_fake_tls_ttl: None,
                        pause_after: Duration::ZERO,
                    });
                }
                _ => {
                    let owned_pieces = build_multi_split_sni_chunks(&r1, &r2, sni_bounds);
                    let total = owned_pieces.len();
                    for (idx, piece) in owned_pieces.into_iter().enumerate() {
                        chunks.push_back(DesyncChunk {
                            data: piece,
                            ttl: None,
                            use_oob: false,
                            use_fake_tls_ttl: None,
                            pause_after: if idx + 1 < total {
                                extra_delay
                            } else {
                                Duration::ZERO
                            },
                        });
                    }
                }
            }
            return chunks;
        }
    }

    // 3. Fallback when TLS record splitting is disabled on TLS ClientHello
    if let Some(cut) = find_raw_tls_sni_split_offset(payload, fallback_pos) {
        let (p1, p2) = payload.split_at(cut);
        let ttl = strategy_preferred_ttl(strategy);
        if strategy_prefers_oob(strategy) {
            push_oob(&mut chunks, p1, ttl, step_delay);
        } else {
            chunks.push_back(DesyncChunk {
                data: p1.to_vec(),
                ttl,
                use_oob: false,
                use_fake_tls_ttl: None,
                pause_after: step_delay,
            });
        }
        chunks.push_back(DesyncChunk {
            data: p2.to_vec(),
            ttl: None,
            use_oob: false,
            use_fake_tls_ttl: None,
            pause_after: Duration::ZERO,
        });
        return chunks;
    }

    // 4. Plain HTTP Host header splitting
    if profile.http_host_mix {
        if let Some(owned) = split_http_host_chunks(payload, true) {
            if matches!(
                strategy,
                DesyncStrategy::RawMultiSplitSni
                    | DesyncStrategy::MssSplitSni
                    | DesyncStrategy::SniMicroLadder
                    | DesyncStrategy::OobMultiSplit
            ) {
                let total = owned.len();
                for (idx, piece) in owned.into_iter().enumerate() {
                    let pause = if idx + 1 < total {
                        step_delay
                    } else {
                        Duration::ZERO
                    };
                    if strategy_prefers_oob(strategy) && idx == 1 {
                        push_oob(&mut chunks, &piece, None, pause);
                    } else {
                        chunks.push_back(DesyncChunk {
                            data: piece,
                            ttl: None,
                            use_oob: false,
                            use_fake_tls_ttl: None,
                            pause_after: pause,
                        });
                    }
                }
                return chunks;
            }
        }
        if let Some((h1, h2)) = split_http_host_request(payload, true) {
            let ttl = strategy_preferred_ttl(strategy);
            if strategy_prefers_oob(strategy) {
                push_oob(&mut chunks, &h1, ttl, step_delay);
            } else {
                chunks.push_back(DesyncChunk {
                    data: h1,
                    ttl,
                    use_oob: false,
                    use_fake_tls_ttl: None,
                    pause_after: step_delay,
                });
            }
            chunks.push_back(DesyncChunk {
                data: h2,
                ttl: None,
                use_oob: false,
                use_fake_tls_ttl: None,
                pause_after: Duration::ZERO,
            });
            return chunks;
        }
    }

    // 5. Non-TLS / raw MTProto obfuscated2 64B multi-segment + OOB / TTL-disorder fallback
    if payload.len() >= 16 {
        let cuts = if payload.len() >= 48 {
            &[2usize, 16, 36][..]
        } else {
            &[2usize, payload.len() / 2][..]
        };
        let ttl = strategy_preferred_ttl(strategy);
        let oob = strategy_prefers_oob(strategy);
        let mut prev = 0usize;
        for (idx, &c) in cuts.iter().enumerate() {
            if c > prev && c < payload.len() {
                let seg = &payload[prev..c];
                if oob && idx == 1 {
                    push_oob(&mut chunks, seg, ttl, step_delay);
                } else {
                    chunks.push_back(DesyncChunk {
                        data: seg.to_vec(),
                        ttl: if idx == 0 { ttl } else { None },
                        use_oob: false,
                        use_fake_tls_ttl: None,
                        pause_after: step_delay,
                    });
                }
                prev = c;
            }
        }
        chunks.push_back(DesyncChunk {
            data: payload[prev..].to_vec(),
            ttl: None,
            use_oob: false,
            use_fake_tls_ttl: None,
            pause_after: Duration::ZERO,
        });
        return chunks;
    }

    if let Some(pos) = profile.tcp_split_pos {
        if pos > 0 && pos < payload.len() {
            let (first, second) = payload.split_at(pos);
            let ttl = strategy_preferred_ttl(strategy);
            chunks.push_back(DesyncChunk {
                data: first.to_vec(),
                ttl,
                use_oob: false,
                use_fake_tls_ttl: None,
                pause_after: step_delay,
            });
            chunks.push_back(DesyncChunk {
                data: second.to_vec(),
                ttl: None,
                use_oob: false,
                use_fake_tls_ttl: None,
                pause_after: Duration::ZERO,
            });
            return chunks;
        }
    }

    chunks.push_back(DesyncChunk {
        data: payload.to_vec(),
        ttl: None,
        use_oob: false,
        use_fake_tls_ttl: None,
        pause_after: Duration::ZERO,
    });
    chunks
}

/// Non-root zero-copy memfd state backing `FakeTtl*` TCP fast-retransmit desync on Linux/Android.
#[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
pub(crate) struct FakeMemfdState {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    memfd: std::os::fd::OwnedFd,
    real_data: Vec<u8>,
    sent_offset: usize,
    swapped_to_real: bool,
}

impl FakeMemfdState {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn new(fake_data: &[u8], real_data: &[u8]) -> Option<Self> {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        if real_data.is_empty() || fake_data.len() != real_data.len() {
            return None;
        }
        // SAFETY: syscall creates an anonymous close-on-exec memfd; positive fd is wrapped immediately.
        let raw_fd = unsafe {
            libc::syscall(
                libc::SYS_memfd_create,
                c"bf_fake".as_ptr().cast::<libc::c_char>(),
                libc::MFD_CLOEXEC,
            )
        };
        if raw_fd < 0 {
            return None;
        }
        // SAFETY: `raw_fd` was just returned as a brand new open fd by memfd_create.
        let memfd = unsafe { OwnedFd::from_raw_fd(raw_fd as i32) };
        let fd = memfd.as_raw_fd();
        // SAFETY: `fd` is our freshly opened writable memfd.
        if unsafe { libc::ftruncate(fd, fake_data.len() as libc::off_t) } < 0 {
            return None;
        }
        if !pwrite_all_at_zero(fd, fake_data) {
            return None;
        }
        Some(Self {
            memfd,
            real_data: real_data.to_vec(),
            sent_offset: 0,
            swapped_to_real: false,
        })
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    fn new(_fake_data: &[u8], _real_data: &[u8]) -> Option<Self> {
        None
    }

    fn swap_to_real(&mut self) {
        if self.swapped_to_real {
            return;
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            use std::os::fd::AsRawFd;
            let _ = pwrite_all_at_zero(self.memfd.as_raw_fd(), &self.real_data);
        }
        self.swapped_to_real = true;
    }

    #[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
    fn is_done(&self) -> bool {
        self.sent_offset >= self.real_data.len()
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn pwrite_all_at_zero(fd: i32, data: &[u8]) -> bool {
    let mut written = 0usize;
    while written < data.len() {
        let slice = &data[written..];
        // SAFETY: `fd` is a valid memfd descriptor and `slice` points to initialized memory.
        let rc = unsafe {
            libc::pwrite(
                fd,
                slice.as_ptr().cast::<libc::c_void>(),
                slice.len(),
                written as libc::off_t,
            )
        };
        if rc <= 0 {
            if rc < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return false;
        }
        written += rc as usize;
    }
    true
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn sendfile_step_poll(
    stream: &mut TcpStream,
    cx: &mut Context<'_>,
    state: &mut FakeMemfdState,
) -> Poll<io::Result<usize>> {
    use std::os::fd::AsRawFd;
    match stream.poll_write_ready(cx) {
        Poll::Pending => return Poll::Pending,
        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
        Poll::Ready(Ok(())) => {}
    }
    let sock_fd = stream.as_raw_fd();
    let in_fd = state.memfd.as_raw_fd();
    let rem = state.real_data.len().saturating_sub(state.sent_offset);
    let mut off = state.sent_offset as libc::off_t;
    let res = stream.try_io(tokio::io::Interest::WRITABLE, || {
        // SAFETY: both `sock_fd` (non-blocking TCP socket) and `in_fd` (memfd) are open valid descriptors.
        let rc = unsafe { libc::sendfile(sock_fd, in_fd, &mut off, rem) };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(rc as usize)
        }
    });
    match res {
        Ok(0) => Poll::Ready(Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "sendfile returned 0 bytes",
        ))),
        Ok(n) => {
            state.sent_offset = off as usize;
            Poll::Ready(Ok(n))
        }
        Err(e)
            if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::Interrupted =>
        {
            cx.waker().wake_by_ref();
            Poll::Pending
        }
        Err(e) => Poll::Ready(Err(e)),
    }
}

struct TcpTtlRestoreGuard<'a> {
    stream: &'a mut TcpStream,
    orig_ttl: Option<u32>,
}

impl Drop for TcpTtlRestoreGuard<'_> {
    fn drop(&mut self) {
        if self.orig_ttl.is_some() {
            restore_tcp_ttl(self.stream, self.orig_ttl.take());
        }
    }
}

struct UdpTtlRestoreGuard<'a> {
    sock: &'a UdpSocket,
    target: SocketAddr,
    orig_ttl: Option<u32>,
}

impl Drop for UdpTtlRestoreGuard<'_> {
    fn drop(&mut self) {
        if self.orig_ttl.is_some() {
            restore_udp_ttl(self.sock, self.target, self.orig_ttl.take());
        }
    }
}

pub(crate) async fn send_fake_chunk_async(
    stream: &mut TcpStream,
    real_data: &[u8],
    fake_ttl: u32,
    fake_kind: FakePayloadKind,
    pause_after: Duration,
    kept_memfds: &mut Vec<FakeMemfdState>,
) -> io::Result<()> {
    let is_loopback = stream.peer_addr().is_ok_and(|sa| is_loopback_ip(sa.ip()));
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if !is_loopback && !real_data.is_empty() {
        let fake = match fake_kind {
            FakePayloadKind::FullTlsHello => build_fake_tls_client_hello(real_data.len()),
            FakePayloadKind::MidSniDecoy => build_fake_sni_slice(real_data.len()),
        };
        if let Some(orig_ttl) = set_tcp_ttl(stream, fake_ttl) {
            let ttl_guard = TcpTtlRestoreGuard {
                stream: &mut *stream,
                orig_ttl: Some(orig_ttl),
            };
            if let Some(mut state) = FakeMemfdState::new(&fake, real_data) {
                let mut sf_ok = true;
                while !state.is_done() {
                    if ttl_guard.stream.writable().await.is_err() {
                        sf_ok = false;
                        break;
                    }
                    let mut off = state.sent_offset as libc::off_t;
                    let rem = state.real_data.len() - state.sent_offset;
                    let res = {
                        use std::os::fd::AsRawFd;
                        let sock_fd = ttl_guard.stream.as_raw_fd();
                        let in_fd = state.memfd.as_raw_fd();
                        ttl_guard.stream.try_io(tokio::io::Interest::WRITABLE, || {
                            // SAFETY: `sock_fd` and `in_fd` are open valid fds for this synchronous nonblocking call.
                            let rc = unsafe { libc::sendfile(sock_fd, in_fd, &mut off, rem) };
                            if rc < 0 {
                                Err(io::Error::last_os_error())
                            } else {
                                Ok(rc as usize)
                            }
                        })
                    };
                    match res {
                        Ok(0) => {
                            sf_ok = false;
                            break;
                        }
                        Ok(_) => state.sent_offset = off as usize,
                        Err(e)
                            if e.kind() == io::ErrorKind::WouldBlock
                                || e.kind() == io::ErrorKind::Interrupted =>
                        {
                            continue;
                        }
                        Err(_) => {
                            sf_ok = false;
                            break;
                        }
                    }
                }
                if sf_ok {
                    let pause = pause_after.max(Duration::from_millis(4));
                    tokio::time::sleep(pause).await;
                    state.swap_to_real();
                    drop(ttl_guard);
                    kept_memfds.push(state);
                    return Ok(());
                }
                let action = classify_fake_sendfile_failure(state.sent_offset);
                drop(ttl_guard);
                match action {
                    FakeSendFailureAction::FallbackFullWrite => {
                        stream.write_all(real_data).await?;
                        return stream.flush().await;
                    }
                    FakeSendFailureAction::AbortConnection => {
                        state.swap_to_real();
                        kept_memfds.push(state);
                        return Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "partial fake-ttl sendfile aborted",
                        ));
                    }
                }
            }
            drop(ttl_guard);
        }
    }
    let _ = (fake_ttl, fake_kind, pause_after, is_loopback, kept_memfds);
    stream.write_all(real_data).await?;
    stream.flush().await
}

/// Writes the first TCP payload chunk using userspace-safe non-root desync across all Wave 1 &
/// Wave 2 strategies, optionally overriding the `AUTO_CHAIN` strategy.
pub async fn write_tcp_initial_with_strategy(
    stream: &mut TcpStream,
    payload: &[u8],
    profile: &LocalCompatProfile,
    strategy_override: Option<DesyncStrategy>,
) -> io::Result<()> {
    let _ = stream.set_nodelay(true);
    let strategy = resolve_strategy(profile.desync_mode, strategy_override);
    let chunks = build_desync_chunks(payload, profile, strategy);
    let mut kept_memfds = Vec::new();

    for chunk in chunks {
        if let Some((fake_ttl, fake_kind)) = chunk.use_fake_tls_ttl {
            send_fake_chunk_async(
                stream,
                &chunk.data,
                fake_ttl,
                fake_kind,
                chunk.pause_after,
                &mut kept_memfds,
            )
            .await?;
            continue;
        }
        let orig_ttl = chunk.ttl.and_then(|t| set_tcp_ttl(stream, t));
        let ttl_guard = TcpTtlRestoreGuard { stream, orig_ttl };
        let had_ttl = ttl_guard.orig_ttl.is_some();
        let send_res = if chunk.use_oob {
            send_tcp_oob(ttl_guard.stream, &chunk.data).await
        } else {
            async {
                ttl_guard.stream.write_all(&chunk.data).await?;
                ttl_guard.stream.flush().await
            }
            .await
        };
        if had_ttl && !chunk.pause_after.is_zero() {
            tokio::time::sleep(chunk.pause_after).await;
        }
        drop(ttl_guard);
        send_res?;
        if !had_ttl && !chunk.pause_after.is_zero() {
            tokio::time::sleep(chunk.pause_after).await;
        }
    }
    Ok(())
}

/// Writes the first TCP payload chunk using the profile's configured local compatibility settings.
pub async fn write_tcp_initial_with_compat(
    stream: &mut TcpStream,
    payload: &[u8],
    profile: &LocalCompatProfile,
) -> io::Result<()> {
    write_tcp_initial_with_strategy(stream, payload, profile, None).await
}

fn build_multi_split_sni_chunks(
    r1: &[u8],
    r2: &[u8],
    sni_bounds: Option<(usize, usize, usize)>,
) -> Vec<Vec<u8>> {
    let mut pieces = Vec::with_capacity(6);
    if let Some((sni_start, _, sni_end)) = sni_bounds {
        let c1a = 1usize.min(r1.len());
        let sni_cut_r1 = (5 + sni_start + 6).min(r1.len());
        if c1a > 0 {
            pieces.push(r1[..c1a].to_vec());
        }
        if sni_cut_r1 > c1a && sni_cut_r1 < r1.len() {
            pieces.push(r1[c1a..sni_cut_r1].to_vec());
            pieces.push(r1[sni_cut_r1..].to_vec());
        } else if c1a < r1.len() {
            pieces.push(r1[c1a..].to_vec());
        }

        let p1_payload_len = r1.len().saturating_sub(5);
        let rem_sni_end = 5 + sni_end.saturating_sub(p1_payload_len);
        let c2a = 1usize.min(r2.len());
        if c2a > 0 {
            pieces.push(r2[..c2a].to_vec());
        }
        if rem_sni_end > c2a + 2 && rem_sni_end < r2.len() {
            let c2b = rem_sni_end - 2;
            pieces.push(r2[c2a..c2b].to_vec());
            pieces.push(r2[c2b..].to_vec());
        } else if c2a < r2.len() {
            pieces.push(r2[c2a..].to_vec());
        }
    } else {
        pieces.push(r1.to_vec());
        pieces.push(r2.to_vec());
    }
    pieces
}

#[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FakeSendFailureAction {
    FallbackFullWrite,
    AbortConnection,
}

#[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
fn classify_fake_sendfile_failure(sent_offset: usize) -> FakeSendFailureAction {
    if sent_offset == 0 {
        FakeSendFailureAction::FallbackFullWrite
    } else {
        FakeSendFailureAction::AbortConnection
    }
}

pub const WIN_CLAMP_RESTORE_BYTES: usize = 6144;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FakePayloadKind {
    FullTlsHello,
    MidSniDecoy,
}

struct DesyncChunk {
    data: Vec<u8>,
    ttl: Option<u32>,
    use_oob: bool,
    use_fake_tls_ttl: Option<(u32, FakePayloadKind)>,
    pause_after: Duration,
}

#[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
enum FakePollStage {
    Sending {
        state: FakeMemfdState,
        orig_ttl: Option<u32>,
    },
    Sleeping {
        state: FakeMemfdState,
        orig_ttl: Option<u32>,
        sleep: Pin<Box<tokio::time::Sleep>>,
    },
}

enum FirstWritePhase {
    Ready,
    Writing {
        chunks: VecDeque<DesyncChunk>,
        offset: usize,
        delay: Option<Pin<Box<tokio::time::Sleep>>>,
        orig_ttl: Option<u32>,
        ttl_lowered: bool,
        fake_stage: Option<FakePollStage>,
        consumed_len: usize,
    },
    Done,
}

/// Wraps a `TcpStream` so a TLS client (`tokio_rustls`) sends its first TLS ClientHello
/// with the selected Wave 1/Wave 2 desync strategy, restores optional `TCP_WINDOW_CLAMP` after
/// the server responds, and streams subsequent bytes untouched.
pub struct DesyncFirstWriteStream {
    inner: TcpStream,
    compat: LocalCompatProfile,
    strategy: DesyncStrategy,
    phase: FirstWritePhase,
    win_clamp_restored: bool,
    win_clamp_rx_bytes: usize,
    #[allow(dead_code)]
    kept_memfds: Vec<FakeMemfdState>,
}

impl DesyncFirstWriteStream {
    pub fn new(inner: TcpStream, compat: LocalCompatProfile) -> Self {
        let strategy = resolve_strategy(compat.desync_mode, None);
        Self::with_strategy(inner, compat, strategy)
    }

    pub fn with_strategy(
        inner: TcpStream,
        compat: LocalCompatProfile,
        strategy: DesyncStrategy,
    ) -> Self {
        let _ = inner.set_nodelay(true);
        let win_clamp_restored = strategy_tcp_window_clamp(strategy).is_none();
        Self {
            inner,
            compat,
            strategy,
            phase: FirstWritePhase::Ready,
            win_clamp_restored,
            win_clamp_rx_bytes: 0,
            kept_memfds: Vec::new(),
        }
    }

    fn drive_writing(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let inner = &mut self.inner;
        let kept_memfds = &mut self.kept_memfds;
        loop {
            let FirstWritePhase::Writing {
                chunks,
                offset,
                delay,
                orig_ttl,
                ttl_lowered,
                fake_stage,
                consumed_len,
            } = &mut self.phase
            else {
                return Poll::Ready(Ok(0));
            };

            if let Some(sleep_fut) = delay.as_mut() {
                match sleep_fut.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(()) => {
                        *delay = None;
                        if *ttl_lowered {
                            restore_tcp_ttl(inner, *orig_ttl);
                            *orig_ttl = None;
                            *ttl_lowered = false;
                        }
                    }
                }
            }

            if let Some(stage) = fake_stage.as_mut() {
                match stage {
                    FakePollStage::Sleeping {
                        orig_ttl: _f_ttl,
                        sleep,
                        ..
                    } => match sleep.as_mut().poll(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(()) => {
                            let Some(FakePollStage::Sleeping {
                                mut state,
                                orig_ttl: saved_ttl,
                                ..
                            }) = fake_stage.take()
                            else {
                                unreachable!();
                            };
                            state.swap_to_real();
                            restore_tcp_ttl(inner, saved_ttl);
                            kept_memfds.push(state);
                            chunks.pop_front();
                            *offset = 0;
                            continue;
                        }
                    },
                    FakePollStage::Sending { .. } => {
                        #[cfg(any(target_os = "linux", target_os = "android"))]
                        {
                            let FakePollStage::Sending {
                                state,
                                orig_ttl: _f_ttl,
                            } = stage
                            else {
                                unreachable!();
                            };
                            match sendfile_step_poll(inner, cx, state) {
                                Poll::Pending => return Poll::Pending,
                                Poll::Ready(Ok(_)) => {
                                    if state.is_done() {
                                        let Some(FakePollStage::Sending {
                                            state,
                                            orig_ttl: saved_ttl,
                                        }) = fake_stage.take()
                                        else {
                                            unreachable!();
                                        };
                                        let pause = chunks
                                            .front()
                                            .map(|c| c.pause_after)
                                            .unwrap_or(Duration::from_millis(4))
                                            .max(Duration::from_millis(4));
                                        *fake_stage = Some(FakePollStage::Sleeping {
                                            state,
                                            orig_ttl: saved_ttl,
                                            sleep: Box::pin(tokio::time::sleep(pause)),
                                        });
                                    }
                                    continue;
                                }
                                Poll::Ready(Err(err)) => {
                                    let Some(FakePollStage::Sending {
                                        mut state,
                                        orig_ttl: saved_ttl,
                                    }) = fake_stage.take()
                                    else {
                                        unreachable!();
                                    };
                                    restore_tcp_ttl(inner, saved_ttl);
                                    match classify_fake_sendfile_failure(state.sent_offset) {
                                        FakeSendFailureAction::FallbackFullWrite => {
                                            *offset = 0;
                                            if let Some(front) = chunks.front_mut() {
                                                front.use_fake_tls_ttl = None;
                                            }
                                            continue;
                                        }
                                        FakeSendFailureAction::AbortConnection => {
                                            state.swap_to_real();
                                            kept_memfds.push(state);
                                            self.phase = FirstWritePhase::Done;
                                            return Poll::Ready(Err(err));
                                        }
                                    }
                                }
                            }
                        }
                        #[cfg(not(any(target_os = "linux", target_os = "android")))]
                        {
                            let _ = stage;
                            *fake_stage = None;
                        }
                    }
                }
            }

            let Some(front) = chunks.front_mut() else {
                let total = *consumed_len;
                restore_tcp_ttl(inner, *orig_ttl);
                return Poll::Ready(Ok(total));
            };

            if *offset == 0 {
                if let Some((fake_ttl, fake_kind)) = front.use_fake_tls_ttl.take() {
                    let is_loopback = inner.peer_addr().is_ok_and(|sa| is_loopback_ip(sa.ip()));
                    if !is_loopback && !front.data.is_empty() {
                        let fake = match fake_kind {
                            FakePayloadKind::FullTlsHello => {
                                build_fake_tls_client_hello(front.data.len())
                            }
                            FakePayloadKind::MidSniDecoy => build_fake_sni_slice(front.data.len()),
                        };
                        if let Some(saved) = set_tcp_ttl(inner, fake_ttl) {
                            if let Some(state) = FakeMemfdState::new(&fake, &front.data) {
                                *fake_stage = Some(FakePollStage::Sending {
                                    state,
                                    orig_ttl: Some(saved),
                                });
                                continue;
                            }
                            restore_tcp_ttl(inner, Some(saved));
                        }
                    }
                }
                if !*ttl_lowered {
                    if let Some(t) = front.ttl {
                        *orig_ttl = set_tcp_ttl(inner, t);
                        *ttl_lowered = orig_ttl.is_some();
                    }
                }
            }

            let slice = &front.data[*offset..];
            let write_poll = if front.use_oob {
                write_chunk_oob_step(inner, cx, slice)
            } else {
                Pin::new(&mut *inner).poll_write(cx, slice)
            };

            match write_poll {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => {
                    restore_tcp_ttl(inner, *orig_ttl);
                    self.phase = FirstWritePhase::Done;
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(0)) => {
                    restore_tcp_ttl(inner, *orig_ttl);
                    self.phase = FirstWritePhase::Done;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "TLS desync write returned 0 bytes",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    let front_len = front.data.len();
                    let pause = front.pause_after;
                    *offset += n;
                    if *offset >= front_len {
                        let need_ttl_restore = *ttl_lowered;
                        chunks.pop_front();
                        *offset = 0;
                        if !pause.is_zero() {
                            *delay = Some(Box::pin(tokio::time::sleep(pause)));
                        } else if need_ttl_restore {
                            restore_tcp_ttl(inner, *orig_ttl);
                            *orig_ttl = None;
                            *ttl_lowered = false;
                        }
                    }
                }
            }
        }
    }
}

fn write_chunk_oob_step(
    inner: &mut TcpStream,
    cx: &mut Context<'_>,
    chunk: &[u8],
) -> Poll<io::Result<usize>> {
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        ready_to_write_oob(inner, cx, inner.as_raw_fd(), chunk)
    }
    #[cfg(not(unix))]
    {
        let plain = chunk.strip_suffix(b"a").unwrap_or(chunk);
        if plain.is_empty() {
            return Poll::Ready(Ok(chunk.len()));
        }
        Pin::new(inner).poll_write(cx, plain)
    }
}

#[cfg(unix)]
fn ready_to_write_oob(
    stream: &mut TcpStream,
    cx: &mut Context<'_>,
    fd: i32,
    chunk: &[u8],
) -> Poll<io::Result<usize>> {
    if chunk.is_empty() {
        return Poll::Ready(Ok(0));
    }
    // Write all bytes before the trailing 1-byte OOB decoy as normal TCP data first.
    if chunk.len() > 1 {
        return Pin::new(stream).poll_write(cx, &chunk[..chunk.len() - 1]);
    }
    match stream.poll_write_ready(cx) {
        Poll::Pending => return Poll::Pending,
        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
        Poll::Ready(Ok(())) => {}
    }
    let res = stream.try_io(tokio::io::Interest::WRITABLE, || {
        // SAFETY: `fd` belongs to `stream` and `chunk` is a valid 1-byte slice for this call.
        let rc = unsafe {
            libc::send(
                fd,
                chunk.as_ptr().cast::<libc::c_void>(),
                chunk.len(),
                libc::MSG_OOB,
            )
        };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(rc as usize)
        }
    });
    match res {
        Ok(n) => Poll::Ready(Ok(n)),
        Err(e)
            if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::Interrupted =>
        {
            cx.waker().wake_by_ref();
            Poll::Pending
        }
        Err(e)
            if e.raw_os_error() == Some(libc::EOPNOTSUPP)
                || e.raw_os_error() == Some(libc::EINVAL) =>
        {
            Poll::Ready(Ok(chunk.len()))
        }
        Err(e) => Poll::Ready(Err(e)),
    }
}

impl Drop for DesyncFirstWriteStream {
    fn drop(&mut self) {
        if let FirstWritePhase::Writing {
            orig_ttl,
            ttl_lowered,
            fake_stage,
            ..
        } = &mut self.phase
        {
            if *ttl_lowered {
                restore_tcp_ttl(&self.inner, orig_ttl.take());
                *ttl_lowered = false;
            }
            if let Some(
                FakePollStage::Sending { orig_ttl, .. } | FakePollStage::Sleeping { orig_ttl, .. },
            ) = fake_stage.as_mut()
            {
                restore_tcp_ttl(&self.inner, orig_ttl.take());
            }
        }
    }
}

impl AsyncRead for DesyncFirstWriteStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if matches!(self.phase, FirstWritePhase::Writing { .. }) {
            match self.drive_writing(cx) {
                Poll::Ready(Ok(_)) => {
                    self.phase = FirstWritePhase::Done;
                }
                Poll::Ready(Err(e)) => {
                    self.phase = FirstWritePhase::Done;
                    return Poll::Ready(Err(e));
                }
                Poll::Pending => {}
            }
        }
        let prev_len = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if !self.win_clamp_restored
            && matches!(res, Poll::Ready(Ok(())))
            && buf.filled().len() > prev_len
        {
            self.win_clamp_rx_bytes = self
                .win_clamp_rx_bytes
                .saturating_add(buf.filled().len() - prev_len);
            if self.win_clamp_rx_bytes >= WIN_CLAMP_RESTORE_BYTES {
                restore_tcp_window_clamp(&self.inner);
                self.win_clamp_restored = true;
            }
        }
        res
    }
}

impl AsyncWrite for DesyncFirstWriteStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &self.phase {
            FirstWritePhase::Done => Pin::new(&mut self.inner).poll_write(cx, buf),
            FirstWritePhase::Writing { .. } => match self.drive_writing(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Err(e)) => {
                    self.phase = FirstWritePhase::Done;
                    Poll::Ready(Err(e))
                }
                Poll::Ready(Ok(_)) => {
                    self.phase = FirstWritePhase::Done;
                    Pin::new(&mut self.inner).poll_write(cx, buf)
                }
            },
            FirstWritePhase::Ready => {
                if buf.is_empty() {
                    return Poll::Ready(Ok(0));
                }
                let chunks = build_desync_chunks(buf, &self.compat, self.strategy);
                self.phase = FirstWritePhase::Writing {
                    chunks,
                    offset: 0,
                    delay: None,
                    orig_ttl: None,
                    ttl_lowered: false,
                    fake_stage: None,
                    consumed_len: buf.len(),
                };
                match self.drive_writing(cx) {
                    Poll::Pending => Poll::Ready(Ok(buf.len())),
                    Poll::Ready(Ok(_)) => {
                        self.phase = FirstWritePhase::Done;
                        Poll::Ready(Ok(buf.len()))
                    }
                    Poll::Ready(Err(e)) => {
                        self.phase = FirstWritePhase::Done;
                        Poll::Ready(Err(e))
                    }
                }
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if matches!(self.phase, FirstWritePhase::Writing { .. }) {
            match self.drive_writing(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => {
                    self.phase = FirstWritePhase::Done;
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(_)) => {
                    self.phase = FirstWritePhase::Done;
                }
            }
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if matches!(self.phase, FirstWritePhase::Writing { .. }) {
            match self.drive_writing(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(_)) => {
                    self.phase = FirstWritePhase::Done;
                }
            }
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Builds a 1200-byte forged QUIC v2 Long Header decoy sharing DCID/SCID with a QUIC v1 Initial.
pub fn build_quic_v2_upgrade_decoy(real_quic_initial: &[u8]) -> Option<Vec<u8>> {
    // QUIC v1 Long Header: first byte has bit 0x80 set, version bytes [1..5] == 0x00000001
    if real_quic_initial.len() < 7 || (real_quic_initial[0] & 0x80) == 0 {
        return None;
    }
    if real_quic_initial[1..5] != [0x00, 0x00, 0x00, 0x01] {
        return None;
    }
    let dcid_len = real_quic_initial[5] as usize;
    let scid_len_idx = 6 + dcid_len;
    if scid_len_idx >= real_quic_initial.len() {
        return None;
    }
    let scid_len = real_quic_initial[scid_len_idx] as usize;
    let header_end = scid_len_idx + 1 + scid_len;
    if header_end > real_quic_initial.len() || dcid_len > 20 || scid_len > 20 {
        return None;
    }

    let mut out = vec![0u8; 1200];
    // QUIC v2 Initial header byte + version 0x6b3343cf + identical DCID/SCID
    out[0] = 0xd0;
    out[1..5].copy_from_slice(&[0x6b, 0x33, 0x43, 0xcf]);
    out[5..header_end].copy_from_slice(&real_quic_initial[5..header_end]);
    Some(out)
}

fn build_pseudo_quic_decoy(seed: u8, len: usize) -> Vec<u8> {
    let mut decoy = Vec::with_capacity(len.max(64));
    decoy.extend_from_slice(&[0xc3, 0x00, 0x00, 0x00, 0x01, 0x08]);
    for i in 0..8u8 {
        decoy.push(0x41u8.wrapping_add(seed).wrapping_add(i));
    }
    decoy.push(0x00);
    while decoy.len() < len.max(64) {
        let idx = decoy.len() as u8;
        decoy.push(idx.wrapping_mul(37) ^ seed.wrapping_add(0x5a));
    }
    decoy
}

fn build_stun_voice_decoy(seed: u8) -> Vec<u8> {
    let mut decoy = Vec::with_capacity(48);
    // STUN Binding Request header + magic cookie 0x2112a442
    decoy.extend_from_slice(&[0x00, 0x01, 0x00, 0x1c, 0x21, 0x12, 0xa4, 0x42]);
    for i in 0..40u8 {
        decoy.push(0x73u8.wrapping_add(i.wrapping_mul(13)) ^ seed);
    }
    decoy
}

/// Sends userspace UDP compatibility datagrams on QUIC Initial packets and (optionally)
/// voice ICE/STUN/Discord discovery handshakes using TTL-bounded realistic decoys so active
/// media RTP packets stay untouched.
pub async fn send_udp_with_compat(
    sock: &UdpSocket,
    target: SocketAddr,
    payload: &[u8],
    profile: &LocalCompatProfile,
) -> io::Result<usize> {
    let is_quic_v1_initial = payload.len() >= 120
        && (payload[0] & 0xf0) == 0xc0
        && payload[1..5] == [0x00, 0x00, 0x00, 0x01];
    let is_voice_handshake = profile.udp_voice_compat && is_voice_discovery_udp(payload);
    let decoy_count = profile.udp_decoy_count.min(8);
    let need_decoys = (profile.quic_upgrade_v2 && is_quic_v1_initial)
        || ((is_quic_v1_initial || is_voice_handshake) && decoy_count > 0);

    if need_decoys && !is_loopback_ip(target.ip()) && profile.fake_ttl > 0 {
        if let Some(orig_ttl) = set_udp_ttl(sock, target, u32::from(profile.fake_ttl.clamp(1, 32)))
        {
            let ttl_guard = UdpTtlRestoreGuard {
                sock,
                target,
                orig_ttl: Some(orig_ttl),
            };

            if profile.quic_upgrade_v2 && is_quic_v1_initial {
                if let Some(decoy) = build_quic_v2_upgrade_decoy(payload) {
                    let _ = sock.send_to(&decoy, target).await;
                }
            }

            if (is_quic_v1_initial || is_voice_handshake) && decoy_count > 0 {
                for round in 0..decoy_count {
                    let decoy = if is_voice_handshake && !is_quic_v1_initial {
                        build_stun_voice_decoy(round)
                    } else {
                        build_pseudo_quic_decoy(round, 64.min(payload.len()))
                    };
                    let _ = sock.send_to(&decoy, target).await;
                }
            }

            drop(ttl_guard);
        }
    }

    if is_quic_v1_initial
        && profile.udplen_padding > 0
        && payload.len() + (profile.udplen_padding as usize) <= 1350
    {
        let mut padded = Vec::with_capacity(payload.len() + profile.udplen_padding as usize);
        padded.extend_from_slice(payload);
        padded.resize(payload.len() + profile.udplen_padding as usize, 0);
        sock.send_to(&padded, target).await
    } else {
        sock.send_to(payload, target).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn sample_tls_client_hello(sni: &str) -> Vec<u8> {
        let host_bytes = sni.as_bytes();
        let sni_entry_len = 3 + host_bytes.len();
        let sni_list_len = sni_entry_len;
        let ext_payload_len = 2 + sni_list_len;
        let ext_total_len = 4 + ext_payload_len;

        let mut body = Vec::with_capacity(64 + ext_total_len);
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
        body.extend_from_slice(&[0x11; 32]); // random
        body.push(0x00); // session id len
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher suites
        body.extend_from_slice(&[0x01, 0x00]); // compression
        body.extend_from_slice(&(ext_total_len as u16).to_be_bytes());
        body.extend_from_slice(&0x0000u16.to_be_bytes()); // SNI ext type
        body.extend_from_slice(&(ext_payload_len as u16).to_be_bytes());
        body.extend_from_slice(&(sni_list_len as u16).to_be_bytes());
        body.push(0x00);
        body.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
        body.extend_from_slice(host_bytes);

        let hs_len = body.len();
        let mut hs = Vec::with_capacity(4 + hs_len);
        hs.push(0x01); // ClientHello
        hs.push(((hs_len >> 16) & 0xff) as u8);
        hs.push(((hs_len >> 8) & 0xff) as u8);
        hs.push((hs_len & 0xff) as u8);
        hs.extend_from_slice(&body);

        let mut rec = Vec::with_capacity(5 + hs.len());
        rec.extend_from_slice(&[0x16, 0x03, 0x01]);
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn early_framing_preserves_handshake_tail_and_write_boundaries() -> io::Result<()> {
        let input = sample_tls_client_hello("api.example");
        let mut with_tail = input.clone();
        with_tail.extend_from_slice(b"tail");
        for mode in AUTO_CHAIN
            .into_iter()
            .filter(|s| strategy_name(*s).starts_with("early_"))
        {
            let name = strategy_name(mode);
            assert_eq!(crate::parse_desync_strategy_name(name), Some(mode));
            assert_eq!(resolve_strategy(strategy_to_desync_mode(mode), None), mode);
            let (records, paced) =
                early_records(&with_tail, mode).ok_or_else(|| io::Error::other("no framing"))?;
            assert_eq!(
                records.len(),
                if paced {
                    if name.contains("name") {
                        3
                    } else {
                        2
                    }
                } else {
                    1
                }
            );
            let wire = records.concat();
            assert_eq!(wire[4], if name.contains("four") { 4 } else { 2 });
            let mut rest = wire.as_slice();
            let mut original = Vec::new();
            while rest.len() > 4 {
                let length = u16::from_be_bytes([rest[3], rest[4]]) as usize;
                original.extend_from_slice(&rest[5..5 + length]);
                rest = &rest[5 + length..];
            }
            assert_eq!(original, input[5..]);
            assert_eq!(rest, b"tail");
            assert!(early_records(&input[..input.len() - 1], mode).is_none());
        }
        Ok(())
    }

    #[tokio::test]
    async fn desync_first_write_stream_supports_all_auto_chain_strategies() -> io::Result<()> {
        let hello = sample_tls_client_hello("www.youtube.com");
        let compat = LocalCompatProfile {
            tls_record_split: true,
            tcp_split_pos: Some(2),
            split_delay_ms: 1,
            ..LocalCompatProfile::default()
        };

        for strat in AUTO_CHAIN {
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let addr = listener.local_addr()?;

            let srv = tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await?;
                let mut buf = Vec::new();
                sock.read_to_end(&mut buf).await?;
                Ok::<Vec<u8>, io::Error>(buf)
            });

            let tcp = TcpStream::connect(addr).await?;
            let mut wrapped = DesyncFirstWriteStream::with_strategy(tcp, compat.clone(), strat);
            wrapped.write_all(&hello).await?;
            wrapped.flush().await?;
            wrapped.shutdown().await?;

            let received = srv.await.map_err(io::Error::other)??;
            assert!(
                received.len() >= hello.len() && received[0] == 0x16 && received[1] == 0x03,
                "expected valid TLS ClientHello bytes for {strat:?}, got {} bytes",
                received.len()
            );
            if matches!(
                strat,
                DesyncStrategy::RawSplitSni
                    | DesyncStrategy::RawMultiSplitSni
                    | DesyncStrategy::MssSplitSni
                    | DesyncStrategy::RawOobSni
                    | DesyncStrategy::RawDisorderSni
            ) {
                assert_eq!(
                    received, hello,
                    "raw strategy {strat:?} must preserve record bytes"
                );
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn post_quantum_client_hello_sni_split_preserves_payload() -> io::Result<()> {
        // Build an ~1850-byte Post-Quantum-sized TLS ClientHello with trailing key_share padding + SNI.
        let sni = b"rr3---sn-axq7en7e.googlevideo.com";
        let sni_ext_len = 2 + 3 + sni.len();
        let padding_len = 1720usize;
        let all_exts_len = 4 + padding_len + 4 + sni_ext_len;
        let mut body = Vec::with_capacity(64 + all_exts_len);
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0x22; 32]);
        body.push(0x00);
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
        body.extend_from_slice(&[0x01, 0x00]);
        body.extend_from_slice(&(all_exts_len as u16).to_be_bytes());
        body.extend_from_slice(&0x0033u16.to_be_bytes()); // key_share-like extension before SNI
        body.extend_from_slice(&(padding_len as u16).to_be_bytes());
        body.resize(body.len() + padding_len, 0xab);
        body.extend_from_slice(&0x0000u16.to_be_bytes()); // SNI extension
        body.extend_from_slice(&(sni_ext_len as u16).to_be_bytes());
        body.extend_from_slice(&((3 + sni.len()) as u16).to_be_bytes());
        body.push(0x00);
        body.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        body.extend_from_slice(sni);

        let hs_len = body.len();
        let mut pq = vec![
            0x16,
            0x03,
            0x01,
            (((hs_len + 4) >> 8) & 0xff) as u8,
            ((hs_len + 4) & 0xff) as u8,
            0x01,
            ((hs_len >> 16) & 0xff) as u8,
            ((hs_len >> 8) & 0xff) as u8,
            (hs_len & 0xff) as u8,
        ];
        pq.extend_from_slice(&body);
        assert!(pq.len() > 1800);

        let cut = find_raw_tls_sni_split_offset(&pq, 5).unwrap_or(0);
        assert!(
            cut > 1700 && cut < pq.len(),
            "SNI midpoint cut {cut} should fall inside trailing SNI of {}B PQ ClientHello",
            pq.len()
        );

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await?;
            let mut buf = Vec::new();
            sock.read_to_end(&mut buf).await?;
            Ok::<Vec<u8>, io::Error>(buf)
        });
        let mut client = TcpStream::connect(addr).await?;
        write_tcp_initial_with_strategy(
            &mut client,
            &pq,
            &LocalCompatProfile::default(),
            Some(DesyncStrategy::RawSplitSni),
        )
        .await?;
        client.shutdown().await?;
        let received = srv.await.map_err(io::Error::other)??;
        assert_eq!(received, pq);
        Ok(())
    }

    #[test]
    fn sni_extraction_hostlists_and_raw_multisplit_chunks_work() {
        let hello = sample_tls_client_hello("rr4---sn-axq.googlevideo.com");
        assert_eq!(
            extract_tls_sni_host(&hello).as_deref(),
            Some("rr4---sn-axq.googlevideo.com")
        );
        assert_eq!(
            classify_sni_category("rr4---sn-axq.googlevideo.com"),
            "youtube"
        );
        assert_eq!(classify_sni_category("gateway.discord.gg"), "discord");
        assert_eq!(classify_sni_category("kws2.web.telegram.org"), "telegram");
        assert_eq!(classify_sni_category("e1.whatsapp.net"), "whatsapp");
        assert_eq!(classify_sni_category("github.com"), "other");

        let map = BTreeMap::from([
            ("youtube".to_string(), TcpDesyncMode::RawMultiSplit),
            ("googlevideo.com".to_string(), TcpDesyncMode::MssSplit),
            ("discord.com".to_string(), TcpDesyncMode::RawSplit),
        ]);
        assert_eq!(
            resolve_sni_override_mode(Some("rr4---sn-axq.googlevideo.com"), &map),
            Some(TcpDesyncMode::MssSplit)
        );
        assert_eq!(
            resolve_sni_override_mode(Some("m.youtube.com"), &map),
            Some(TcpDesyncMode::RawMultiSplit)
        );
        assert_eq!(
            resolve_sni_override_mode(Some("discord.com"), &map),
            Some(TcpDesyncMode::RawSplit)
        );
        assert_eq!(resolve_sni_override_mode(Some("example.org"), &map), None);

        let chunks = build_raw_multi_split_sni_chunks(&hello, 2).unwrap_or_default();
        assert!(chunks.len() >= 3);
        let reassembled: Vec<u8> = chunks.into_iter().flatten().collect();
        assert_eq!(reassembled, hello);

        let cache = DesyncStrategyCache::default();
        let ip1 = "142.250.1.1"
            .parse::<IpAddr>()
            .unwrap_or(IpAddr::from([127, 0, 0, 1]));
        let ip2 = "142.250.1.2"
            .parse::<IpAddr>()
            .unwrap_or(IpAddr::from([127, 0, 0, 1]));
        cache.record_success_for_flow(1, ip1, Some("youtube"), 2);
        assert_eq!(cache.preferred_for_flow(1, ip2, Some("youtube")), 2);
        cache.record_success_for_flow(1, ip2, Some("youtube"), 4);
        assert_eq!(cache.reserve_for_flow(1, ip2, Some("youtube")), Some(2));
        assert_eq!(cache.preferred_for_flow(1, ip2, Some("other")), 0);
        assert_eq!(
            cache.preferred_for_flow(1, IpAddr::from([1u8; 16]), Some("youtube")),
            0
        );
        assert_eq!(cache.advance_for_flow(1, ip2, Some("youtube"), 4), 2);
        assert_eq!(cache.reserve_for_flow(1, ip2, Some("youtube")), None);
    }

    #[tokio::test]
    async fn wave2_multi_record_ladder_and_mtproto_strategies_preserve_payloads() -> io::Result<()>
    {
        let hello = sample_tls_client_hello("kws2.web.telegram.org");

        // Multi-record 3- and 4-slice ClientHello reassembles to exact inner handshake payload.
        for (cuts, fuzz) in [(3usize, false), (4usize, true)] {
            let recs = split_tls_client_hello_multi_record(&hello, cuts, fuzz)
                .ok_or_else(|| io::Error::other("multi-record split returned None"))?;
            assert!(recs.len() >= 3);
            let mut inner = Vec::new();
            for (idx, r) in recs.iter().enumerate() {
                assert_eq!(r[0], 0x16);
                assert_eq!(r[1], 0x03);
                if fuzz {
                    assert_eq!(r[2], if idx % 2 == 0 { 0x01 } else { 0x03 });
                }
                let rlen = u16::from_be_bytes([r[3], r[4]]) as usize;
                assert_eq!(r.len(), 5 + rlen);
                inner.extend_from_slice(&r[5..]);
            }
            assert_eq!(inner, &hello[5..]);
        }

        // SNI micro-ladder reassembles byte-for-byte with hello.
        let ladder = build_sni_micro_ladder_chunks(&hello)
            .ok_or_else(|| io::Error::other("micro-ladder returned None"))?;
        assert!(ladder.len() >= 6);
        let reassembled_ladder: Vec<u8> = ladder.into_iter().flatten().collect();
        assert_eq!(reassembled_ladder, hello);

        // Every Wave 2 strategy delivers valid TLS bytes over loopback.
        let compat = LocalCompatProfile::default();
        for strat in WAVE2_STRATEGIES {
            let mode = strategy_to_desync_mode(strat);
            assert_eq!(resolve_strategy(mode, None), strat);

            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let addr = listener.local_addr()?;
            let srv = tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await?;
                let mut buf = Vec::new();
                sock.read_to_end(&mut buf).await?;
                Ok::<Vec<u8>, io::Error>(buf)
            });

            let tcp = TcpStream::connect(addr).await?;
            let mut wrapped = DesyncFirstWriteStream::with_strategy(tcp, compat.clone(), strat);
            wrapped.write_all(&hello).await?;
            wrapped.flush().await?;
            wrapped.shutdown().await?;

            let received = srv.await.map_err(io::Error::other)??;
            assert!(received.len() >= hello.len());
            assert_eq!(received[0], 0x16);
        }

        // 64-byte non-TLS MTProto obfuscated2 stream preserves payload under OOB/hybrid split.
        let mtproto_init: Vec<u8> = (0u8..64u8).collect();
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await?;
            let mut buf = Vec::new();
            sock.read_to_end(&mut buf).await?;
            Ok::<Vec<u8>, io::Error>(buf)
        });
        let mut client = TcpStream::connect(addr).await?;
        write_tcp_initial_with_strategy(
            &mut client,
            &mtproto_init,
            &compat,
            Some(DesyncStrategy::RawSplitSni),
        )
        .await?;
        client.shutdown().await?;
        let rx_mt = srv.await.map_err(io::Error::other)??;
        assert_eq!(rx_mt, mtproto_init);

        // WhatsApp Noise_XX / ED headers must never be modified, split, or tagged with MSG_OOB/low TTL.
        let wa_noise = {
            let mut v = b"WA\x06\x03\x00\x00\x24\x12\x22\x0a\x20".to_vec();
            v.extend_from_slice(&[0x42u8; 32]);
            v
        };
        let wa_ed = {
            let mut v = b"ED\x00\x01WA\x06\x03\x00\x00\x24\x12\x22\x0a\x20".to_vec();
            v.extend_from_slice(&[0x24u8; 32]);
            v
        };
        assert!(is_whatsapp_noise_handshake(&wa_noise));
        assert!(is_whatsapp_noise_handshake(&wa_ed));
        assert!(!is_whatsapp_noise_handshake(&hello));
        assert!(!is_whatsapp_noise_handshake(&mtproto_init));
        assert!(!is_whatsapp_noise_handshake(b"GET / HTTP/1.1\r\n"));
        for strat in [
            DesyncStrategy::RawOobSni,
            DesyncStrategy::Ttl3DisorderOob,
            DesyncStrategy::FakeTtlOob,
            DesyncStrategy::WinClampMssDisorder,
            DesyncStrategy::RawSplitSni,
        ] {
            for frame in [&wa_noise, &wa_ed] {
                let c = build_desync_chunks(frame, &compat, strat);
                assert_eq!(
                    c.len(),
                    1,
                    "expected single chunk for WhatsApp Noise under {strat:?}"
                );
                assert_eq!(c[0].data, *frame);
                assert!(!c[0].use_oob);
                assert!(c[0].ttl.is_none());
                assert!(c[0].use_fake_tls_ttl.is_none());
            }
        }

        // Verify fake ClientHello builder exact sizing and new mobile strategies over loopback.
        for len in [8usize, 40, 75, 76, 78, 79, 185, 512] {
            let fake = build_fake_tls_client_hello(len);
            assert_eq!(fake.len(), len);
            if len >= 75 {
                assert_eq!(extract_tls_sni_host(&fake).as_deref(), Some("ya.ru"));
            }
        }
        assert_eq!(build_fake_sni_slice(19).len(), 19);
        assert!(build_fake_sni_slice(19).starts_with(b"ya.ru"));
        for strat in [
            DesyncStrategy::Split1OobSni,
            DesyncStrategy::OobPos1,
            DesyncStrategy::FakeTtlTlsRec,
            DesyncStrategy::FakeTtlOob,
            DesyncStrategy::Split1DisorderSni,
            DesyncStrategy::Disorder1TlsRecSni,
            DesyncStrategy::HostFakeSplit,
            DesyncStrategy::FakeTtl3TlsRecOob,
            DesyncStrategy::MultiDisorderSni,
            DesyncStrategy::WinClampMssDisorder,
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let addr = listener.local_addr()?;
            let srv = tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await?;
                let mut buf = Vec::new();
                sock.read_to_end(&mut buf).await?;
                Ok::<Vec<u8>, io::Error>(buf)
            });
            let tcp = TcpStream::connect(addr).await?;
            let mut wrapped = DesyncFirstWriteStream::with_strategy(tcp, compat.clone(), strat);
            wrapped.write_all(&hello).await?;
            wrapped.flush().await?;
            wrapped.shutdown().await?;
            let rx = srv.await.map_err(io::Error::other)??;
            if matches!(
                strat,
                DesyncStrategy::Split1DisorderSni
                    | DesyncStrategy::HostFakeSplit
                    | DesyncStrategy::MultiDisorderSni
            ) {
                assert_eq!(
                    rx, hello,
                    "raw strategy {strat:?} must preserve exact bytes"
                );
            } else {
                assert!(rx.len() >= hello.len() && rx[0] == 0x16);
            }
        }
        Ok(())
    }

    #[test]
    fn fake_sendfile_partial_progress_aborts_instead_of_mixing_streams() {
        assert_eq!(
            classify_fake_sendfile_failure(0),
            FakeSendFailureAction::FallbackFullWrite
        );
        assert_eq!(
            classify_fake_sendfile_failure(1),
            FakeSendFailureAction::AbortConnection
        );
        assert_eq!(
            classify_fake_sendfile_failure(512),
            FakeSendFailureAction::AbortConnection
        );
    }

    fn collect_tls_record_payloads(chunks: &VecDeque<DesyncChunk>) -> (Vec<u8>, usize) {
        let mut wire = Vec::new();
        for c in chunks {
            if c.use_oob {
                wire.extend_from_slice(&c.data[..c.data.len().saturating_sub(1)]);
            } else {
                wire.extend_from_slice(&c.data);
            }
        }
        let mut pos = 0usize;
        let mut count = 0usize;
        let mut joined = Vec::new();
        while pos + 5 <= wire.len() {
            assert_eq!(wire[pos], 0x16, "expected TLS handshake record");
            let len = u16::from_be_bytes([wire[pos + 3], wire[pos + 4]]) as usize;
            assert!(pos + 5 + len <= wire.len(), "truncated TLS record");
            joined.extend_from_slice(&wire[pos + 5..pos + 5 + len]);
            pos += 5 + len;
            count += 1;
        }
        assert_eq!(pos, wire.len(), "leftover trailing bytes");
        (joined, count)
    }

    #[test]
    fn new_wave2_strategies_preserve_transcript_and_expected_timing() {
        let hello = sample_tls_client_hello("api.openai.com");
        let orig_body = &hello[5..];
        let profile = LocalCompatProfile::default();

        for strat in [
            DesyncStrategy::EarlyTwoHold,
            DesyncStrategy::EarlyNameHold,
            DesyncStrategy::TlsRecMicro16,
            DesyncStrategy::TlsRecMicroSniOob,
            DesyncStrategy::FakeTtlEarlyName,
        ] {
            let chunks = build_desync_chunks(&hello, &profile, strat);
            let (joined, rec_count) = collect_tls_record_payloads(&chunks);
            assert_eq!(joined, orig_body, "transcript mismatch for {strat:?}");
            assert!(
                rec_count >= 2,
                "expected multiple TLS records for {strat:?}"
            );
            match strat {
                DesyncStrategy::EarlyTwoHold => {
                    assert!(chunks[0].pause_after >= Duration::from_millis(80));
                }
                DesyncStrategy::EarlyNameHold => {
                    assert!(chunks
                        .iter()
                        .any(|c| c.pause_after >= Duration::from_millis(70)));
                }
                DesyncStrategy::TlsRecMicro16 => {
                    assert!((4..=16).contains(&rec_count));
                }
                DesyncStrategy::TlsRecMicroSniOob => {
                    assert!(chunks.iter().any(|c| c.use_oob));
                    assert!(rec_count >= 4);
                }
                DesyncStrategy::FakeTtlEarlyName => {
                    assert!(chunks.iter().any(|c| c.use_fake_tls_ttl.is_some()));
                }
                _ => {}
            }
        }

        let dis_chunks = build_desync_chunks(&hello, &profile, DesyncStrategy::DisorderSniHold);
        let dis_joined: Vec<u8> = dis_chunks.iter().flat_map(|c| c.data.clone()).collect();
        assert_eq!(dis_joined, hello);
        assert_eq!(dis_chunks[0].ttl, Some(1));
        assert!(dis_chunks
            .iter()
            .any(|c| c.pause_after >= Duration::from_millis(80)));
    }

    #[test]
    fn handshake_pacer_delays_only_rapid_bursts_for_same_host() {
        let pacer = HandshakePacer::default();
        let t0 = std::time::Instant::now();
        assert_eq!(pacer.register_and_delay("ChatGPT.com.", t0), Duration::ZERO);
        assert_eq!(
            pacer.register_and_delay("chatgpt.com", t0 + Duration::from_millis(50)),
            Duration::ZERO
        );
        let third_delay = pacer.register_and_delay("chatgpt.com", t0 + Duration::from_millis(100));
        assert!(third_delay >= Duration::from_millis(300));
        assert_eq!(
            pacer.register_and_delay("other.example", t0 + Duration::from_millis(110)),
            Duration::ZERO
        );
        assert_eq!(
            pacer.register_and_delay("chatgpt.com", t0 + Duration::from_millis(900)),
            Duration::ZERO
        );
        pacer.clear();
        assert_eq!(
            pacer.register_and_delay("chatgpt.com", t0 + Duration::from_millis(910)),
            Duration::ZERO
        );
    }

    #[test]
    fn turn3_strategies_preserve_transcript_and_family_tracking_works() {
        let hello = sample_tls_client_hello("api.openai.com");
        let orig_body = &hello[5..];
        let profile = LocalCompatProfile::default();

        for strat in [
            DesyncStrategy::EarlyTwoOob,
            DesyncStrategy::DisorderEarlyTwoOob,
            DesyncStrategy::TlsRecMicro8,
            DesyncStrategy::TlsRecRandMicro,
            DesyncStrategy::TlsRecSniSplitHold,
            DesyncStrategy::FakeTtlMicroSni,
            DesyncStrategy::StmsTinySplit,
        ] {
            let chunks = build_desync_chunks(&hello, &profile, strat);
            let (joined, rec_count) = collect_tls_record_payloads(&chunks);
            assert_eq!(joined, orig_body, "transcript mismatch for {strat:?}");
            assert!(
                rec_count >= 2,
                "expected multiple TLS records for {strat:?}"
            );
            assert!(strategy_uses_tls_record_split(strat));
            match strat {
                DesyncStrategy::EarlyTwoOob => {
                    assert!(chunks.iter().any(|c| c.use_oob));
                }
                DesyncStrategy::DisorderEarlyTwoOob => {
                    assert!(chunks.iter().any(|c| c.use_oob && c.ttl == Some(1)));
                }
                DesyncStrategy::TlsRecMicro8 => {
                    assert!(rec_count >= 4);
                }
                DesyncStrategy::TlsRecRandMicro => {
                    assert!(rec_count >= 3);
                    assert!(chunks.iter().any(|c| !c.pause_after.is_zero()));
                }
                DesyncStrategy::TlsRecSniSplitHold => {
                    assert!(chunks
                        .iter()
                        .any(|c| c.pause_after >= Duration::from_millis(80)));
                }
                DesyncStrategy::FakeTtlMicroSni => {
                    assert!(chunks.iter().any(|c| c.use_fake_tls_ttl.is_some()));
                }
                DesyncStrategy::StmsTinySplit => {
                    assert_eq!(strategy_tcp_mss(strat, &profile), Some(88));
                    assert_eq!(strategy_tcp_window_clamp(strat), Some(1024));
                    assert!(chunks[0].data.len() <= 2);
                }
                _ => {}
            }
        }

        // Plain HTTP Host micro-split preserves payload semantics and chunks Host tightly.
        let http = b"GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: test\r\n\r\n";
        let http_chunks = build_desync_chunks(http, &profile, DesyncStrategy::HttpHostMicroSplit);
        let http_joined: Vec<u8> = http_chunks.iter().flat_map(|c| c.data.clone()).collect();
        assert!(http_chunks.len() >= 4);
        assert!(String::from_utf8_lossy(&http_joined)
            .to_ascii_lowercase()
            .contains("host: example.com"));
        // TLS fallback for HttpHostMicroSplit keeps raw bytes exact.
        let tls_fallback =
            build_desync_chunks(&hello, &profile, DesyncStrategy::HttpHostMicroSplit);
        let tls_joined: Vec<u8> = tls_fallback.iter().flat_map(|c| c.data.clone()).collect();
        assert_eq!(tls_joined, hello);

        // StrategyFamily adaptive failure/success tracking.
        let cache = DesyncStrategyCache::default();
        assert_eq!(cache.family_failure_score(1, DesyncStrategy::RawOobSni), 0);
        cache.record_family_failure(1, DesyncStrategy::RawOobSni);
        cache.record_family_failure(1, DesyncStrategy::OobPos1);
        assert_eq!(
            cache.family_failure_score(1, DesyncStrategy::EarlyTwoOob),
            2
        );
        assert_eq!(
            cache.family_failure_score(1, DesyncStrategy::TlsRecMicro8),
            0
        );
        cache.record_family_success(1, DesyncStrategy::DisorderEarlyTwoOob);
        assert_eq!(cache.family_failure_score(1, DesyncStrategy::RawOobSni), 0);

        // UCB1 MAB ranks untried families first, then prefers high-success families.
        let mab = DesyncStrategyCache::default();
        for _ in 0..8 {
            mab.record_family_failure(7, DesyncStrategy::RawSplitSni);
        }
        for _ in 0..8 {
            mab.record_family_success(7, DesyncStrategy::TlsRecMicro8);
        }
        let ranked = mab.ucb1_rank_families(
            7,
            &[
                DesyncStrategy::RawSplitSni,
                DesyncStrategy::TlsRecMicro8,
                DesyncStrategy::EarlyTwoOob,
            ],
        );
        assert_eq!(ranked[0], DesyncStrategy::EarlyTwoOob);
        assert_eq!(ranked[1], DesyncStrategy::TlsRecMicro8);
        assert_eq!(ranked[2], DesyncStrategy::RawSplitSni);

        // LocalDesyncMutator produces bounded parameters and respects HandshakePacer.
        let mutator = LocalDesyncMutator::default();
        let pacer = HandshakePacer::default();
        let t0 = std::time::Instant::now();
        let (p1, w1) = mutator.next_mutation("api.example.com", &pacer, t0);
        let (p2, w2) = mutator.next_mutation(
            "api.example.com",
            &pacer,
            t0 + std::time::Duration::from_millis(20),
        );
        let (p3, w3) = mutator.next_mutation(
            "api.example.com",
            &pacer,
            t0 + std::time::Duration::from_millis(40),
        );
        for p in [p1, p2, p3] {
            assert!((1..=6).contains(&p.split_offset));
            assert!((4..=28).contains(&p.split_delay_ms));
            assert!((6..=24).contains(&p.micro_record_bytes));
        }
        assert!(w1.is_zero() && w2.is_zero() && w3 >= std::time::Duration::from_millis(300));
    }

    #[test]
    fn regression_oob_multisplit_http_preserves_host_and_marks_oob() {
        let req = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let profile = LocalCompatProfile {
            http_host_mix: false,
            ..LocalCompatProfile::default()
        };
        let chunks = build_desync_chunks(req, &profile, DesyncStrategy::OobMultiSplit);
        let mut rebuilt = Vec::new();
        let mut saw_oob = false;
        for c in chunks {
            if c.use_oob {
                saw_oob = true;
                // Kernel delivers MSG_OOB as out-of-band urgent byte, leaving data[..len-1] in stream.
                rebuilt.extend_from_slice(&c.data[..c.data.len().saturating_sub(1)]);
            } else {
                rebuilt.extend_from_slice(&c.data);
            }
        }
        assert!(
            saw_oob,
            "expected OOB flag on OobMultiSplit HTTP Host split"
        );
        assert_eq!(rebuilt, req);
    }

    #[test]
    fn regression_handshake_pacer_spaces_four_rapid_handshakes() {
        let pacer = HandshakePacer::default();
        let t0 = std::time::Instant::now();
        let d1 = pacer.register_and_delay("burst.example", t0);
        let d2 = pacer.register_and_delay("burst.example", t0 + Duration::from_millis(10));
        let d3 = pacer.register_and_delay("burst.example", t0 + Duration::from_millis(20));
        let d4 = pacer.register_and_delay("burst.example", t0 + Duration::from_millis(30));
        assert!(d1.is_zero() && d2.is_zero());
        assert!(d3 >= Duration::from_millis(300));
        assert!(
            d4 >= d3,
            "4th rapid handshake must wait at least as long as 3rd"
        );
    }

    #[test]
    fn regression_tls_record_split_flag_gates_winclamp_strategies() {
        assert!(strategy_uses_tls_record_split(
            DesyncStrategy::WinClampMssDisorder
        ));
        assert!(strategy_uses_tls_record_split(
            DesyncStrategy::HybridWinClampOob
        ));
        let hello = sample_tls_client_hello("video.example.com");
        let profile = LocalCompatProfile {
            tls_record_split: false,
            ..LocalCompatProfile::default()
        };
        for strat in [
            DesyncStrategy::WinClampMssDisorder,
            DesyncStrategy::HybridWinClampOob,
        ] {
            let chunks = build_desync_chunks(&hello, &profile, strat);
            let mut rebuilt = Vec::new();
            for c in chunks {
                if c.use_oob {
                    rebuilt.extend_from_slice(&c.data[..c.data.len().saturating_sub(1)]);
                } else {
                    rebuilt.extend_from_slice(&c.data);
                }
            }
            assert_eq!(rebuilt, hello);
        }
    }

    #[test]
    fn regression_connect_http_split_and_trailing_dot_sni_normalization() {
        let req = b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n";
        let split = split_http_host_request(req, false);
        assert!(split.is_some());
        if let Some((a, b)) = split {
            let mut joined = a;
            joined.extend_from_slice(&b);
            assert_eq!(joined, req);
        }
        let hello = sample_tls_client_hello("Example.COM.");
        assert_eq!(extract_tls_sni_host(&hello).as_deref(), Some("example.com"));
        let mut map = BTreeMap::new();
        map.insert("*.EXAMPLE.COM.".to_string(), TcpDesyncMode::Split);
        assert_eq!(
            resolve_sni_override_mode(Some("sub.example.com."), &map),
            Some(TcpDesyncMode::Split)
        );
    }

    #[tokio::test]
    async fn iter3_desync_first_write_stream_preserves_second_write_after_pending_flush() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};

        let Ok(listener) = TcpListener::bind("127.0.0.1:0").await else {
            panic!("bind failed");
        };
        let Ok(addr) = listener.local_addr() else {
            panic!("local_addr failed");
        };
        let server = tokio::spawn(async move {
            let Ok((mut sock, _)) = listener.accept().await else {
                return Vec::new();
            };
            let mut out = Vec::new();
            let _ = sock.read_to_end(&mut out).await;
            out
        });
        let Ok(client) = TcpStream::connect(addr).await else {
            panic!("connect failed");
        };
        let hello = sample_tls_client_hello("example.com");
        let mut expected = hello.clone();
        expected.extend_from_slice(b"SECOND");

        let mut s = DesyncFirstWriteStream::with_strategy(
            client,
            LocalCompatProfile::default(),
            DesyncStrategy::RawSplitSni,
        );
        if s.write_all(&hello).await.is_err() {
            panic!("first write failed");
        }
        if s.flush().await.is_err() {
            panic!("flush failed");
        }
        if s.write_all(b"SECOND").await.is_err() {
            panic!("second write failed");
        }
        if s.shutdown().await.is_err() {
            panic!("shutdown failed");
        }
        let Ok(got) = server.await else {
            panic!("server join failed");
        };
        assert_eq!(got, expected);
    }

    #[test]
    fn whatsapp_noise_prefix_and_expected_len_handle_split_ed_and_wa_headers() {
        // Standalone WA header + 36-byte body (43 bytes total).
        let mut wa_frame = b"WA\x06\x03\x00\x00\x24".to_vec();
        wa_frame.extend_from_slice(&[0x42u8; 36]);

        assert!(is_whatsapp_noise_prefix(b"W"));
        assert!(is_whatsapp_noise_prefix(b"WA"));
        assert!(is_whatsapp_noise_prefix(b"WA\x06"));
        assert!(is_whatsapp_noise_prefix(&wa_frame[..4]));
        assert!(is_whatsapp_noise_handshake(&wa_frame));
        assert_eq!(whatsapp_noise_handshake_expected_len(&wa_frame[..6]), None);
        assert!(whatsapp_noise_handshake_incomplete(&wa_frame[..6]));
        assert_eq!(whatsapp_noise_handshake_expected_len(&wa_frame), Some(43));
        assert!(whatsapp_noise_handshake_incomplete(&wa_frame[..20]));
        assert!(!whatsapp_noise_handshake_incomplete(&wa_frame));

        // ED\x00\x01 + 5-byte edge block + WA\x06\x03 + 12-byte body (7 + 5 + 7 + 12 = 31 bytes).
        let mut ed_wa = b"ED\x00\x01\x00\x00\x05edge!".to_vec();
        ed_wa.extend_from_slice(b"WA\x06\x03\x00\x00\x0c");
        ed_wa.extend_from_slice(&[0x11u8; 12]);

        assert!(is_whatsapp_noise_prefix(b"E"));
        assert!(is_whatsapp_noise_prefix(b"ED"));
        assert!(is_whatsapp_noise_prefix(b"ED\x00"));
        assert!(is_whatsapp_noise_handshake(b"ED\x00\x02\x00\x00\x00"));
        assert!(!is_whatsapp_noise_handshake(b"ED\x00\x05\x00\x00\x00"));
        assert_eq!(whatsapp_noise_handshake_expected_len(&ed_wa[..6]), None);
        assert!(whatsapp_noise_handshake_incomplete(&ed_wa[..6]));
        assert!(whatsapp_noise_handshake_incomplete(&ed_wa[..12]));
        assert!(whatsapp_noise_handshake_incomplete(&ed_wa[..15]));
        assert_eq!(whatsapp_noise_handshake_expected_len(&ed_wa), Some(31));
        assert!(whatsapp_noise_handshake_incomplete(&ed_wa[..30]));
        assert!(!whatsapp_noise_handshake_incomplete(&ed_wa));

        // Invalid non-WA body after ED header must stop waiting immediately.
        let non_wa_after_ed = b"ED\x00\x01\x00\x00\x02abHTTP/1.1";
        assert_eq!(whatsapp_noise_handshake_expected_len(non_wa_after_ed), None);
        assert!(!whatsapp_noise_handshake_incomplete(non_wa_after_ed));

        // Oversized ED length (> 4096) or zero/oversized WA length must not stall.
        assert!(!whatsapp_noise_handshake_incomplete(
            b"ED\x00\x01\x00\x20\x00abcd"
        ));
        assert!(!whatsapp_noise_handshake_incomplete(
            b"WA\x06\x03\x00\x00\x00"
        ));
        assert!(!whatsapp_noise_handshake_incomplete(
            b"WA\x06\x03\x01\x00\x00"
        ));
        assert!(!is_whatsapp_noise_prefix(b"GET / HTTP/1.1\r\n"));
        assert!(!whatsapp_noise_handshake_incomplete(b"GET / HTTP/1.1\r\n"));
    }

    #[test]
    fn os_connectivity_check_hosts_and_204_http_probes_detected_accurately() {
        for host in [
            "connectivitycheck.gstatic.com",
            "CONNECTIVITYCHECK.ANDROID.COM.",
            "clients1.google.com",
            "clients3.google.com",
            "connect.rom.miui.com",
            "connectivitycheck.platform.hicloud.com",
            "connectivitycheck.cbg-app.huawei.com",
            "wifi.vivo.com.cn",
            "captive.apple.com",
            "www.msftconnecttest.com",
            "www.msftncsi.com",
            "dns.msftncsi.com",
            "detectportal.firefox.com",
            "nmcheck.gnome.org",
            "networkcheck.kde.org",
        ] {
            assert!(is_os_connectivity_check_host(host), "expected {host} true");
        }
        for host in ["www.youtube.com", "mmg.whatsapp.net", "example.com", ""] {
            assert!(
                !is_os_connectivity_check_host(host),
                "expected {host} false"
            );
        }

        assert!(is_connectivity_204_http_request(
            b"GET /generate_204 HTTP/1.1\r\nHost: connectivitycheck.gstatic.com\r\n\r\n"
        ));
        assert!(is_connectivity_204_http_request(
            b"HEAD /gen_204?t=123 HTTP/1.1\r\nHost: clients3.google.com\r\n\r\n"
        ));
        assert!(is_connectivity_204_http_request(
            b"GET /hotspot-detect.html HTTP/1.0\r\nHost: captive.apple.com\r\n\r\n"
        ));
        assert!(is_connectivity_204_http_request(
            b"GET /connecttest.txt HTTP/1.1\r\nHost: www.msftconnecttest.com\r\n\r\n"
        ));
        assert!(is_connectivity_204_http_request(
            b"GET /ncsi.txt HTTP/1.1\r\nHost: www.msftncsi.com\r\n\r\n"
        ));
        assert!(is_connectivity_204_http_request(
            b"GET /canonical.html HTTP/1.1\r\nHost: detectportal.firefox.com\r\n\r\n"
        ));
        assert!(!is_connectivity_204_http_request(
            b"GET /generate_204_fake HTTP/1.1\r\nHost: example.com\r\n\r\n"
        ));
        assert!(!is_connectivity_204_http_request(
            b"POST /generate_204 HTTP/1.1\r\nHost: connectivitycheck.gstatic.com\r\n\r\n"
        ));
        assert!(!is_connectivity_204_http_request(b"\x16\x03\x01\x00\x20"));
    }

    #[tokio::test]
    async fn iter1_desync_first_write_stream_completes_on_read_without_flush() {
        let listener = match TcpListener::bind("127.0.0.1:0").await {
            Ok(l) => l,
            Err(e) => panic!("bind failed: {e}"),
        };
        let addr = match listener.local_addr() {
            Ok(a) => a,
            Err(e) => panic!("local_addr failed: {e}"),
        };
        let hello = sample_tls_client_hello("www.youtube.com");
        let expected_min = hello.len() + 5;
        let srv = tokio::spawn(async move {
            let Ok((mut sock, _)) = listener.accept().await else {
                return Vec::new();
            };
            let mut got = Vec::new();
            let mut buf = [0u8; 2048];
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            while tokio::time::Instant::now() < deadline {
                match tokio::time::timeout(Duration::from_millis(300), sock.read(&mut buf)).await {
                    Ok(Ok(n)) if n > 0 => {
                        got.extend_from_slice(&buf[..n]);
                        if got.len() >= expected_min {
                            let _ = sock.write_all(b"OK_REPLY").await;
                            break;
                        }
                    }
                    _ => break,
                }
            }
            got
        });

        let tcp = match TcpStream::connect(addr).await {
            Ok(s) => s,
            Err(e) => panic!("connect failed: {e}"),
        };
        let compat = LocalCompatProfile {
            tls_record_split: true,
            split_delay_ms: 5,
            ..LocalCompatProfile::default()
        };
        let mut wrapped =
            DesyncFirstWriteStream::with_strategy(tcp, compat, DesyncStrategy::EarlyTwoPaced);
        if let Err(e) = wrapped.write_all(&hello).await {
            panic!("write_all failed: {e}");
        }
        // Intentionally DO NOT call flush() before read()!
        let mut reply = [0u8; 16];
        let n = match tokio::time::timeout(Duration::from_secs(2), wrapped.read(&mut reply)).await {
            Ok(Ok(n)) => n,
            other => panic!("expected reply without flush, got {other:?}"),
        };
        assert_eq!(&reply[..n], b"OK_REPLY");
        let _ = srv.await;
    }

    #[test]
    fn iter1_desync_cache_normalizes_case_and_trailing_dot() {
        let cache = DesyncStrategyCache::default();
        let ip = IpAddr::V4(std::net::Ipv4Addr::new(142, 250, 74, 14));
        cache.record_success_for_flow(1, ip, Some("YouTube.COM."), 5);
        assert_eq!(cache.preferred_for_flow(1, ip, Some("youtube.com")), 5);
        cache.record_success_for_flow(1, ip, Some(" youtube.com "), 7);
        assert_eq!(cache.reserve_for_flow(1, ip, Some("YOUTUBE.COM.")), Some(5));
        let next = cache.advance_for_flow(1, ip, Some("YouTube.com."), 7);
        assert_eq!(next, 5);
    }

    #[tokio::test]
    async fn iter1_send_udp_with_compat_skips_decoys_on_loopback_and_zero_ttl() {
        let srv = match UdpSocket::bind("127.0.0.1:0").await {
            Ok(s) => s,
            Err(e) => panic!("bind failed: {e}"),
        };
        let dst = match srv.local_addr() {
            Ok(a) => a,
            Err(e) => panic!("local_addr failed: {e}"),
        };
        let cli = match UdpSocket::bind("127.0.0.1:0").await {
            Ok(s) => s,
            Err(e) => panic!("cli bind failed: {e}"),
        };
        let mut quic_init = vec![0xc3u8; 1200];
        quic_init[1..5].copy_from_slice(&[0x00, 0x00, 0x00, 0x01]);
        quic_init[5] = 8;
        let compat = LocalCompatProfile {
            quic_upgrade_v2: true,
            udp_decoy_count: 4,
            fake_ttl: 3,
            ..LocalCompatProfile::default()
        };
        let sent = match send_udp_with_compat(&cli, dst, &quic_init, &compat).await {
            Ok(n) => n,
            Err(e) => panic!("send failed: {e}"),
        };
        assert_eq!(sent, 1200);
        let mut buf = [0u8; 2048];
        let (n, _) =
            match tokio::time::timeout(Duration::from_millis(300), srv.recv_from(&mut buf)).await {
                Ok(Ok(r)) => r,
                other => panic!("expected real packet, got {other:?}"),
            };
        assert_eq!(&buf[..n], quic_init.as_slice());
        // No leaked decoy datagram should follow.
        assert!(
            tokio::time::timeout(Duration::from_millis(120), srv.recv_from(&mut buf))
                .await
                .is_err()
        );
    }
}
