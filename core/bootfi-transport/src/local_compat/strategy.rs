use bootfi_model::{LocalCompatProfile, TcpDesyncMode};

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
    /// Stage 4.1: Full cloned ClientHello carrying a whitelisted SNI sent with measured low TTL.
    FakeTtlWhitelist,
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
        | DesyncStrategy::FakeTtlMicroSni
        | DesyncStrategy::FakeTtlWhitelist => StrategyFamily::FakeTtl,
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
/// Includes Stage 4.1 (`FakeTtlWhitelist`) and Stage 4.3 (the 5 previously uncatalogued strategies).
pub const WAVE2_STRATEGIES: [DesyncStrategy; 37] = [
    DesyncStrategy::FakeTtlWhitelist,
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
    // Stage 4.3: five ready strategies placed at the end of their families.
    DesyncStrategy::DisorderTlsRec,
    DesyncStrategy::DisOobTlsRec,
    DesyncStrategy::OobTlsRec,
    DesyncStrategy::HybridDisorderMultiTlsRec,
    DesyncStrategy::Ttl3DisorderOob,
];

/// Full failover strategy catalogue used when `TcpDesyncMode::Auto` is active,
/// covering all 49 Wave 1 + Wave 2 strategies (Stages 1.4, 4.1, and 4.3).
pub const AUTO_CHAIN: [DesyncStrategy; 49] = [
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
    DesyncStrategy::FakeTtlWhitelist,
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
    DesyncStrategy::RawMultiSplitSni,
    DesyncStrategy::RawDisorderSni,
    DesyncStrategy::HybridTlsRecOob,
    DesyncStrategy::Ttl2DisorderMss,
    DesyncStrategy::OobMultiSplit,
    DesyncStrategy::TlsRecVerFuzzSni,
    DesyncStrategy::HybridWinClampOob,
    // Stage 4.3: five previously uncatalogued strategies at the tail of their families.
    DesyncStrategy::DisorderTlsRec,
    DesyncStrategy::DisOobTlsRec,
    DesyncStrategy::OobTlsRec,
    DesyncStrategy::HybridDisorderMultiTlsRec,
    DesyncStrategy::Ttl3DisorderOob,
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
        DesyncStrategy::FakeTtlWhitelist => "fake_ttl_whitelist",
    }
}

/// Maps a concrete `DesyncStrategy` back to the user-selectable `TcpDesyncMode`.
pub fn strategy_to_desync_mode(strategy: DesyncStrategy) -> TcpDesyncMode {
    match strategy {
        DesyncStrategy::RawSplitSni => TcpDesyncMode::RawSplit,
        DesyncStrategy::RawMultiSplitSni => TcpDesyncMode::RawMultiSplit,
        DesyncStrategy::MssSplitSni => TcpDesyncMode::MssSplit,
        DesyncStrategy::MultiSplitSniTlsRec => TcpDesyncMode::Split,
        DesyncStrategy::RawOobSni => TcpDesyncMode::Oob,
        DesyncStrategy::OobTlsRec => TcpDesyncMode::OobTlsRec,
        DesyncStrategy::RawDisorderSni => TcpDesyncMode::Disorder,
        DesyncStrategy::DisorderTlsRec => TcpDesyncMode::DisorderTlsRec,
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
        DesyncStrategy::FakeTtlWhitelist => TcpDesyncMode::FakeTtlWhitelist,
    }
}

/// Returns the pre-connect `TCP_MAXSEG` MSS clamp to apply for a strategy/profile pair.
/// Non-MSS strategies ignore `profile.tcp_mss` so a low MSS from another category never throttles
/// normal splits to ~88-byte TCP segments.
pub fn strategy_tcp_mss(strategy: DesyncStrategy, profile: &LocalCompatProfile) -> Option<u16> {
    match strategy {
        DesyncStrategy::MssSplitSni
        | DesyncStrategy::HybridMssOob
        | DesyncStrategy::SniMicroLadder
        | DesyncStrategy::WinClampMssDisorder
        | DesyncStrategy::StmsTinySplit => Some(profile.tcp_mss.unwrap_or(88).clamp(88, 1460)),
        DesyncStrategy::Ttl2DisorderMss => Some(profile.tcp_mss.unwrap_or(104).clamp(88, 1460)),
        _ => None,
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
        TcpDesyncMode::OobTlsRec => DesyncStrategy::OobTlsRec,
        TcpDesyncMode::Disorder => DesyncStrategy::RawDisorderSni,
        TcpDesyncMode::DisorderTlsRec => DesyncStrategy::DisorderTlsRec,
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
        TcpDesyncMode::FakeTtlWhitelist => DesyncStrategy::FakeTtlWhitelist,
    }
}

pub(super) fn strategy_prefers_oob(strategy: DesyncStrategy) -> bool {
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

pub(super) fn strategy_preferred_ttl(strategy: DesyncStrategy) -> Option<u32> {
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
