mod external_dial;
mod external_node;
mod http_l7;
mod smart_dns;

pub use external_dial::ExternalNodeProbeReq;
pub use external_node::{
    probe_target_via_external_node, probe_target_via_external_node_layered,
    ExternalNodeSimpleProbeReq, ExternalProbeError, ExternalProbeSuccess,
};
pub use http_l7::{
    build_l7_http_get_request, classify_l7_http_response, probe_tls_http_l7, L7ProbeOutcome,
    L7ProbeSpec,
};
pub use smart_dns::{
    filter_working_smart_dns, probe_target_via_smart_dns, ActiveSmartDns, SmartDnsProbeReq,
    SmartDnsWin,
};

use bootfi_model::TcpDesyncMode;
use std::time::Duration;

use crate::diagnostics::probe_tls_body_20kb;
use crate::local_compat::{strategy_name, strategy_to_desync_mode, DesyncStrategy};

/// Helper keeping clippy clean for strategy conversion.
pub fn desync_mode_from_strategy_opt(strat: Option<DesyncStrategy>) -> Option<TcpDesyncMode> {
    strat.map(strategy_to_desync_mode)
}

/// Maps `DesyncStrategy` name for summary/progress labels.
pub fn strategy_label_opt(strat: Option<DesyncStrategy>) -> Option<String> {
    strat.map(|s| strategy_name(s).to_string())
}

/// Helper to probe legacy 20KB check cleanly when L7 spec isn't set.
pub async fn probe_tls_body_compat<S>(
    tls: &mut crate::TlsStream<S>,
    host: &str,
    timeout: Duration,
) -> (bool, u32)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    probe_tls_body_20kb(tls, host, timeout).await
}

/// Pure helper checking if a strategy name maps to a `DesyncStrategy`.
pub fn parse_desync_strategy_name(name: &str) -> Option<DesyncStrategy> {
    match name.trim().to_ascii_lowercase().as_str() {
        "raw_split" | "raw_split_sni" | "split_sni" => Some(DesyncStrategy::RawSplitSni),
        "raw_multisplit" | "raw_multi_split" => Some(DesyncStrategy::RawMultiSplitSni),
        "mss_split" => Some(DesyncStrategy::MssSplitSni),
        "split1_oob_sni" => Some(DesyncStrategy::Split1OobSni),
        "split1_disorder_sni" => Some(DesyncStrategy::Split1DisorderSni),
        "disorder1_tlsrec_sni" => Some(DesyncStrategy::Disorder1TlsRecSni),
        "host_fake_split" => Some(DesyncStrategy::HostFakeSplit),
        "fake_ttl3_tlsrec_oob" => Some(DesyncStrategy::FakeTtl3TlsRecOob),
        "multi_disorder_sni" => Some(DesyncStrategy::MultiDisorderSni),
        "winclamp_mss_disorder" => Some(DesyncStrategy::WinClampMssDisorder),
        "early_two" => Some(DesyncStrategy::EarlyTwo),
        "early_four" => Some(DesyncStrategy::EarlyFour),
        "early_name" => Some(DesyncStrategy::EarlyName),
        "early_two_paced" => Some(DesyncStrategy::EarlyTwoPaced),
        "early_four_paced" => Some(DesyncStrategy::EarlyFourPaced),
        "early_name_paced" => Some(DesyncStrategy::EarlyNamePaced),
        "early_two_hold" => Some(DesyncStrategy::EarlyTwoHold),
        "early_name_hold" => Some(DesyncStrategy::EarlyNameHold),
        "tlsrec_micro_16" => Some(DesyncStrategy::TlsRecMicro16),
        "tlsrec_micro_sni_oob" => Some(DesyncStrategy::TlsRecMicroSniOob),
        "disorder_sni_hold" => Some(DesyncStrategy::DisorderSniHold),
        "fake_ttl_early_name" => Some(DesyncStrategy::FakeTtlEarlyName),
        "early_two_oob" => Some(DesyncStrategy::EarlyTwoOob),
        "tlsrec_micro_8" => Some(DesyncStrategy::TlsRecMicro8),
        "tlsrec_rand_micro" => Some(DesyncStrategy::TlsRecRandMicro),
        "tlsrec_sni_split_hold" => Some(DesyncStrategy::TlsRecSniSplitHold),
        "fake_ttl_micro_sni" => Some(DesyncStrategy::FakeTtlMicroSni),
        "stms_tiny_split" => Some(DesyncStrategy::StmsTinySplit),
        "disorder_early_two_oob" => Some(DesyncStrategy::DisorderEarlyTwoOob),
        "http_host_micro_split" => Some(DesyncStrategy::HttpHostMicroSplit),
        "split" => Some(DesyncStrategy::MultiSplitSniTlsRec),
        "raw_oob" => Some(DesyncStrategy::RawOobSni),
        "raw_disorder" => Some(DesyncStrategy::RawDisorderSni),
        "disorder" | "disorder_tlsrec" => Some(DesyncStrategy::DisorderTlsRec),
        "oob" | "oob_tlsrec" => Some(DesyncStrategy::OobTlsRec),
        "disoob" | "dis_oob" => Some(DesyncStrategy::DisOobTlsRec),
        "oob_pos1" => Some(DesyncStrategy::OobPos1),
        "fake_ttl_tlsrec" | "geneva_composite" => Some(DesyncStrategy::FakeTtlTlsRec),
        "fake_ttl_oob" => Some(DesyncStrategy::FakeTtlOob),
        "fake_ttl_whitelist" => Some(DesyncStrategy::FakeTtlWhitelist),
        "hybrid_tlsrec_oob" => Some(DesyncStrategy::HybridTlsRecOob),
        "hybrid_mss_oob" => Some(DesyncStrategy::HybridMssOob),
        "hybrid_disorder_tlsrec" => Some(DesyncStrategy::HybridDisorderMultiTlsRec),
        "oob_multisplit" => Some(DesyncStrategy::OobMultiSplit),
        "ttl2_disorder_mss" => Some(DesyncStrategy::Ttl2DisorderMss),
        "ttl3_disorder_oob" => Some(DesyncStrategy::Ttl3DisorderOob),
        "tlsrec_ver_fuzz" => Some(DesyncStrategy::TlsRecVerFuzzSni),
        "sni_micro_ladder" | "sni_padding_split" => Some(DesyncStrategy::SniMicroLadder),
        "hybrid_winclamp_oob" => Some(DesyncStrategy::HybridWinClampOob),
        _ => None,
    }
}
