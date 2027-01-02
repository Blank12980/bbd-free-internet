use crate::diag_l7::{parse_desync_strategy_name, probe_tls_http_l7, L7ProbeSpec};
use crate::local_compat::{
    strategy_family, strategy_name, strategy_tcp_mss, strategy_tcp_window_clamp,
    strategy_to_desync_mode, DesyncFirstWriteStream, DesyncStrategy, StrategyFamily,
    WAVE1_STRATEGIES, WAVE2_STRATEGIES,
};
use crate::socket::{connect_tcp_protected_with_opts, SharedProtector};
use crate::telegram_ws::probe_telegram_ws_e2e_over_stream;
use crate::tls::{connect_tls_stream, TlsClientProfile};
use bootfi_model::{
    AvailabilityDiagMode, BlockRootCause, LocalCompatProfile, StrategyProbeResult, TcpDesyncMode,
};
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

use super::http_probe::*;
use super::pq_hello::{
    build_browser_pq_client_hello, build_short_client_hello, probe_server_hello_only,
    ServerHelloProbeOutcome,
};

pub(super) struct StrategyAttemptOutcome {
    pub(super) probe: StrategyProbeResult,
    pub(super) l7_root_cause: Option<BlockRootCause>,
    pub(super) http_status: Option<u16>,
    pub(super) retry_after: Option<String>,
    pub(super) strategy: DesyncStrategy,
    pub(super) timed_out_silently: bool,
    pub(super) server_tls_alert: bool,
}

pub(super) struct StrategyProbeReq {
    pub(super) ip: IpAddr,
    pub(super) port: u16,
    pub(super) host: String,
    pub(super) compat: LocalCompatProfile,
    pub(super) strategy: DesyncStrategy,
    pub(super) do_body_probe: bool,
    pub(super) do_ws_upgrade: bool,
    pub(super) l7_spec: Option<L7ProbeSpec>,
    pub(super) ws_request_path: Option<String>,
    pub(super) ws_target_hdr: Option<String>,
    pub(super) timeout: Duration,
    pub(super) sem: Arc<Semaphore>,
}

pub(super) struct StageAProbeReq<'a> {
    pub(super) ip: IpAddr,
    pub(super) port: u16,
    pub(super) host: &'a str,
    pub(super) compat: &'a LocalCompatProfile,
    pub(super) strategy: DesyncStrategy,
    pub(super) timeout: Duration,
    pub(super) check_pq: bool,
    pub(super) sem: &'a Arc<Semaphore>,
}

/// Stage 2.3 + 2.5 fast Stage A probe: tests whether `strategy` elicits a valid TLS ServerHello
/// for a short ClientHello and (optionally) a ~1940-byte browser-like PQ ML-KEM-768 ClientHello.
pub(super) async fn probe_stage_a_server_hello(
    req: StageAProbeReq<'_>,
    protector: &SharedProtector,
) -> (bool, Option<u32>, Option<bool>, bool, bool) {
    let StageAProbeReq {
        ip,
        port,
        host,
        compat,
        strategy,
        timeout,
        check_pq,
        sem,
    } = req;
    let _permit = sem.acquire().await.ok();
    let mss = strategy_tcp_mss(strategy, compat);
    let win_clamp = strategy_tcp_window_clamp(strategy);
    let Ok(mut tcp) = connect_tcp_protected_with_opts(
        SocketAddr::new(ip, port),
        timeout,
        protector.as_ref(),
        true,
        mss,
        win_clamp,
    )
    .await
    else {
        return (false, None, None, true, false);
    };
    let short_ch = build_short_client_hello(host);
    match probe_server_hello_only(&mut tcp, &short_ch, compat, strategy, timeout).await {
        ServerHelloProbeOutcome::ServerHello { rtt_ms } => {
            if !check_pq {
                return (true, Some(rtt_ms), None, false, false);
            }
            // Test browser-like ~1940-byte PQ ClientHello on a second socket so SNI-in-packet-2
            // incompatibilities are caught before Stage B.
            let Ok(mut tcp_pq) = connect_tcp_protected_with_opts(
                SocketAddr::new(ip, port),
                timeout,
                protector.as_ref(),
                true,
                mss,
                win_clamp,
            )
            .await
            else {
                return (true, Some(rtt_ms), Some(false), false, false);
            };
            let pq_ch = build_browser_pq_client_hello(host);
            let pq_ok = matches!(
                probe_server_hello_only(&mut tcp_pq, &pq_ch, compat, strategy, timeout).await,
                ServerHelloProbeOutcome::ServerHello { .. }
            );
            (true, Some(rtt_ms), Some(pq_ok), false, false)
        }
        ServerHelloProbeOutcome::ServerTlsAlert => (false, None, None, false, true),
        ServerHelloProbeOutcome::Timeout => (false, None, None, true, false),
        ServerHelloProbeOutcome::ResetOrEof(_) => (false, None, None, false, false),
    }
}

pub(super) async fn probe_single_strategy(
    req: StrategyProbeReq,
    protector: SharedProtector,
) -> StrategyAttemptOutcome {
    let StrategyProbeReq {
        ip,
        port,
        host,
        compat,
        strategy,
        do_body_probe,
        do_ws_upgrade,
        l7_spec,
        ws_request_path,
        ws_target_hdr,
        timeout,
        sem,
    } = req;
    let sname = strategy_name(strategy).to_string();
    let _permit = sem.acquire().await.ok();
    let started = Instant::now();
    let mss = strategy_tcp_mss(strategy, &compat);
    let win_clamp = strategy_tcp_window_clamp(strategy);
    let tcp = match connect_tcp_protected_with_opts(
        SocketAddr::new(ip, port),
        timeout,
        protector.as_ref(),
        true,
        mss,
        win_clamp,
    )
    .await
    {
        Ok(s) => s,
        Err(e) => {
            let err_str = e.to_string();
            let timed_out = err_str.to_ascii_lowercase().contains("timed out");
            return StrategyAttemptOutcome {
                probe: StrategyProbeResult {
                    strategy: sname,
                    ok: false,
                    tls_rtt_ms: None,
                    ttfb_ms: None,
                    throughput_kbps: None,
                    body_ok: None,
                    body_verified_64kb: None,
                    pq_hello_ok: None,
                    error: Some(err_str),
                },
                l7_root_cause: None,
                http_status: None,
                retry_after: None,
                strategy,
                timed_out_silently: timed_out,
                server_tls_alert: false,
            };
        }
    };
    let tls_profile = TlsClientProfile {
        alpn_http11: do_ws_upgrade || host.eq_ignore_ascii_case(crate::gateway::HOST),
        ..TlsClientProfile::default()
    };
    let verify_64kb = compat.effective_search_flags().verify_body_64kb;
    let wrapped = DesyncFirstWriteStream::with_strategy(tcp, compat, strategy);
    match connect_tls_stream(wrapped, &host, &tls_profile, timeout).await {
        Ok(mut tls) => {
            let tls_ms = started.elapsed().as_millis() as u32;
            let mut body_ok = None;
            let mut body_verified_64kb = None;
            let mut l7_root_cause = None;
            let mut http_status = None;
            let mut retry_after = None;
            let mut l7_ok = true;
            let mut err_msg = None;
            let mut ttfb_ms = None;
            let mut throughput_kbps = None;

            if let Some(ref l7) = l7_spec {
                // Stage 2.4: On Stage B verification, read up to 64 KB for EVERY target when enabled.
                let mut eff_l7 = l7.clone();
                if verify_64kb && !do_ws_upgrade {
                    eff_l7.check_body_20kb = true;
                }
                let l7_out =
                    probe_tls_http_l7(&mut tls, &host, &eff_l7, Duration::from_millis(2600)).await;
                http_status = l7_out.http_status;
                retry_after = l7_out.retry_after;
                ttfb_ms = l7_out.ttfb_ms;
                throughput_kbps = l7_out.throughput_kbps;
                body_verified_64kb = l7_out.body_verified_64kb;
                if eff_l7.check_body_20kb {
                    body_ok = Some(
                        !l7_out.stalled_16k
                            && l7_out.root_cause != BlockRootCause::PathDpi16kThrottle,
                    );
                }
                if !l7_out.ok {
                    l7_ok = false;
                    l7_root_cause = Some(l7_out.root_cause);
                    err_msg = Some(l7_out.detail);
                }
            } else if do_body_probe || (verify_64kb && !do_ws_upgrade) {
                let (ok, kb) =
                    probe_tls_body_20kb(&mut tls, &host, Duration::from_millis(2600)).await;
                body_ok = Some(ok);
                body_verified_64kb = if !ok {
                    Some(false)
                } else if kb >= 64 {
                    Some(true)
                } else {
                    None
                };
                if !ok {
                    err_msg = Some(format!("Body stalled after {kb} KB"));
                    l7_root_cause = Some(BlockRootCause::PathDpi16kThrottle);
                }
            }

            let mut ws_ok = true;
            if do_ws_upgrade {
                let path = ws_request_path.as_deref().unwrap_or("/apiws");
                let dc_id = if host.to_ascii_lowercase().starts_with("kws4")
                    || host.to_ascii_lowercase().starts_with("zws4")
                    || host.eq_ignore_ascii_case("vesta.web.telegram.org")
                    || host.eq_ignore_ascii_case("vesta-1.web.telegram.org")
                    || ws_target_hdr
                        .as_deref()
                        .is_some_and(|t| t.to_ascii_lowercase().starts_with("kws4"))
                {
                    4u8
                } else {
                    2u8
                };
                if let Err(e) = probe_telegram_ws_e2e_over_stream(
                    &mut tls,
                    &host,
                    path,
                    ws_target_hdr.as_deref(),
                    dc_id,
                    timeout,
                )
                .await
                {
                    ws_ok = false;
                    err_msg = Some(format!("WS+MTProto check failed ({e})"));
                }
            }
            let full_ok = body_ok.unwrap_or(true) && l7_ok && ws_ok;
            StrategyAttemptOutcome {
                probe: StrategyProbeResult {
                    strategy: sname,
                    ok: full_ok,
                    tls_rtt_ms: Some(tls_ms),
                    ttfb_ms,
                    throughput_kbps,
                    body_ok,
                    body_verified_64kb,
                    pq_hello_ok: None,
                    error: if full_ok { None } else { err_msg },
                },
                l7_root_cause,
                http_status,
                retry_after,
                strategy,
                timed_out_silently: false,
                server_tls_alert: false,
            }
        }
        Err(e) => {
            let err_str = e.to_string();
            let lower = err_str.to_ascii_lowercase();
            let timed_out = lower.contains("timed out") || lower.contains("timeout");
            let tls_alert = lower.contains("received fatal alert");
            StrategyAttemptOutcome {
                probe: StrategyProbeResult {
                    strategy: sname,
                    ok: false,
                    tls_rtt_ms: None,
                    ttfb_ms: None,
                    throughput_kbps: None,
                    body_ok: None,
                    body_verified_64kb: None,
                    pq_hello_ok: None,
                    error: Some(err_str),
                },
                l7_root_cause: None,
                http_status: None,
                retry_after: None,
                strategy,
                timed_out_silently: timed_out,
                server_tls_alert: tls_alert,
            }
        }
    }
}

pub(super) fn strategy_order_rank(name: &str) -> usize {
    match name {
        "raw_split" => 0,
        "raw_oob" => 1,
        "split1_oob_sni" => 2,
        "split1_disorder_sni" => 3,
        "disorder1_tlsrec_sni" => 4,
        "split" => 5,
        "mss_split" => 6,
        "raw_multisplit" => 7,
        "raw_disorder" => 8,
        "host_fake_split" => 9,
        "fake_ttl3_tlsrec_oob" => 10,
        "fake_ttl_tlsrec" => 11,
        "fake_ttl_oob" => 12,
        "fake_ttl_whitelist" => 9,
        "multi_disorder_sni" => 13,
        "winclamp_mss_disorder" => 14,
        "oob_pos1" => 15,
        "hybrid_mss_oob" => 16,
        "hybrid_tlsrec_oob" => 17,
        "ttl2_disorder_mss" => 18,
        "oob_multisplit" => 19,
        "sni_micro_ladder" => 20,
        "tlsrec_ver_fuzz" => 21,
        "ttl3_disorder_oob" => 22,
        "hybrid_disorder_tlsrec" => 23,
        "hybrid_winclamp_oob" => 24,
        "disoob" | "dis_oob" => 25,
        "disorder" => 26,
        "oob" => 27,
        "early_two" => 28,
        "early_four" => 29,
        "early_name" => 30,
        "early_two_paced" => 31,
        "early_four_paced" => 32,
        "early_name_paced" => 33,
        "early_two_hold" => 34,
        "early_name_hold" => 35,
        "tlsrec_micro_16" => 36,
        "tlsrec_micro_sni_oob" => 37,
        "disorder_sni_hold" => 38,
        "fake_ttl_early_name" => 39,
        "early_two_oob" => 40,
        "tlsrec_micro_8" => 41,
        "tlsrec_rand_micro" => 42,
        "tlsrec_sni_split_hold" => 43,
        "fake_ttl_micro_sni" => 44,
        "stms_tiny_split" => 45,
        "disorder_early_two_oob" => 46,
        "http_host_micro_split" => 47,
        _ => 99,
    }
}

pub(crate) fn is_oob_strategy(name: &str) -> bool {
    matches!(
        name,
        "raw_oob"
            | "oob_pos1"
            | "oob"
            | "disoob"
            | "dis_oob"
            | "split1_oob_sni"
            | "fake_ttl_oob"
            | "fake_ttl3_tlsrec_oob"
            | "hybrid_tlsrec_oob"
            | "hybrid_mss_oob"
            | "oob_multisplit"
            | "ttl3_disorder_oob"
            | "hybrid_winclamp_oob"
            | "tlsrec_micro_sni_oob"
            | "early_two_oob"
            | "disorder_early_two_oob"
    )
}

pub(crate) fn is_strategy_penalized(
    penalized: &BTreeMap<String, Vec<String>>,
    category: &str,
    strat_name: &str,
) -> bool {
    let cand_mode = parse_desync_strategy_name(strat_name).map(strategy_to_desync_mode);
    let matches_list = |list: &[String]| {
        list.iter().any(|entry| {
            if entry.eq_ignore_ascii_case(strat_name) {
                return true;
            }
            if let Some(m) = cand_mode {
                parse_desync_strategy_name(entry.as_str()).map(strategy_to_desync_mode) == Some(m)
            } else {
                false
            }
        })
    };
    let child_role_match = !category.is_empty()
        && category != "*"
        && !category.contains('.')
        && penalized.iter().any(|(k, l)| {
            k.strip_prefix(category)
                .is_some_and(|rest| rest.starts_with('.'))
                && matches_list(l)
        });
    penalized.get(category).is_some_and(|l| matches_list(l))
        || child_role_match
        || category
            .split_once('.')
            .and_then(|(service, _)| penalized.get(service))
            .is_some_and(|l| matches_list(l))
        || penalized.get("*").is_some_and(|l| matches_list(l))
}

/// Orders Wave 2 candidates so unfailed strategy families run before families that already
/// failed in Wave 1 or appear in `penalized`, keeping individually penalized strategies last.
pub(super) fn order_wave2_by_family_health(
    candidates: &[DesyncStrategy],
    wave1_results: &[StrategyProbeResult],
    penalized: &BTreeMap<String, Vec<String>>,
    scope: &str,
) -> Vec<DesyncStrategy> {
    let mut family_failures: HashMap<StrategyFamily, usize> = HashMap::new();
    for res in wave1_results {
        if !res.ok {
            if let Some(strat) = parse_desync_strategy_name(&res.strategy) {
                *family_failures.entry(strategy_family(strat)).or_insert(0) += 1;
            }
        }
    }
    for &strat in WAVE1_STRATEGIES.iter().chain(candidates.iter()) {
        if is_strategy_penalized(penalized, scope, strategy_name(strat)) {
            *family_failures.entry(strategy_family(strat)).or_insert(0) += 2;
        }
    }

    let mut clean: Vec<(usize, usize, DesyncStrategy)> = candidates
        .iter()
        .copied()
        .enumerate()
        .filter(|(_, s)| !is_strategy_penalized(penalized, scope, strategy_name(*s)))
        .map(|(orig_idx, s)| {
            let score = family_failures
                .get(&strategy_family(s))
                .copied()
                .unwrap_or(0);
            (score, orig_idx, s)
        })
        .collect();
    clean.sort_by_key(|(score, orig_idx, _)| (*score, *orig_idx));

    let mut ordered: Vec<DesyncStrategy> = clean.into_iter().map(|(_, _, s)| s).collect();
    for &s in WAVE1_STRATEGIES.iter().chain(candidates.iter()) {
        if is_strategy_penalized(penalized, scope, strategy_name(s)) && !ordered.contains(&s) {
            ordered.push(s);
        }
    }
    ordered
}

pub(crate) fn effective_rank_score_ms(name: &str, rtt_ms: u32, penalized: bool) -> u64 {
    let oob_bias = if is_oob_strategy(name) { 120 } else { 0 };
    let pen = if penalized { 5000 } else { 0 };
    u64::from(rtt_ms) + oob_bias + pen
}

/// Ranks a successful probe balancing low HTTP TTFB, TLS RTT, and sustained body throughput.
pub(crate) fn effective_probe_rank_score_ms(probe: &StrategyProbeResult, penalized: bool) -> u64 {
    let rtt = probe.tls_rtt_ms.unwrap_or(5000);
    let ttfb = probe.ttfb_ms.unwrap_or(rtt);
    let oob_bias = if is_oob_strategy(&probe.strategy) {
        120
    } else {
        0
    };
    let ttfb_penalty = if ttfb > 2500 {
        2500
    } else if ttfb > 1200 {
        1000
    } else {
        0
    };
    let bw_penalty = match probe.throughput_kbps {
        Some(kbps) if kbps < 100 => 3000,
        Some(kbps) if kbps < 250 => 1500,
        _ => 0,
    };
    let pen = if penalized { 5000 } else { 0 };
    u64::from(ttfb) + u64::from(rtt / 2) + oob_bias + ttfb_penalty + bw_penalty + pen
}

pub(super) fn pick_best_from_results_with_penalty(
    results: &[StrategyProbeResult],
    penalized: &BTreeMap<String, Vec<String>>,
    category: &str,
) -> Option<String> {
    results
        .iter()
        .filter(|r| r.ok)
        .min_by_key(|r| {
            let is_pen = is_strategy_penalized(penalized, category, &r.strategy);
            (
                is_pen,
                effective_probe_rank_score_ms(r, is_pen),
                strategy_order_rank(&r.strategy),
            )
        })
        .map(|r| r.strategy.clone())
}

#[cfg(test)]
pub(super) fn pick_best_from_results(results: &[StrategyProbeResult]) -> Option<String> {
    pick_best_from_results_with_penalty(results, &BTreeMap::new(), "")
}

#[allow(dead_code)]
pub(super) fn select_strategies_for_mode(
    mode: AvailabilityDiagMode,
    _configured: TcpDesyncMode,
) -> Vec<DesyncStrategy> {
    if mode == AvailabilityDiagMode::Full {
        let mut all = Vec::with_capacity(WAVE1_STRATEGIES.len() + WAVE2_STRATEGIES.len());
        all.extend_from_slice(&WAVE1_STRATEGIES);
        all.extend_from_slice(&WAVE2_STRATEGIES);
        all
    } else {
        WAVE1_STRATEGIES.to_vec()
    }
}

pub(super) fn canonical_strategy_info(name: &str) -> Option<(DesyncStrategy, &'static str, u8)> {
    match name {
        "raw_split" => Some((DesyncStrategy::RawSplitSni, "raw_split", 4)),
        "early_two" => Some((DesyncStrategy::EarlyTwo, "early_two", 2)),
        "early_four" => Some((DesyncStrategy::EarlyFour, "early_four", 2)),
        "early_name" => Some((DesyncStrategy::EarlyName, "early_name", 2)),
        "early_two_paced" => Some((DesyncStrategy::EarlyTwoPaced, "early_two_paced", 2)),
        "early_four_paced" => Some((DesyncStrategy::EarlyFourPaced, "early_four_paced", 2)),
        "early_name_paced" => Some((DesyncStrategy::EarlyNamePaced, "early_name_paced", 2)),
        "early_two_hold" => Some((DesyncStrategy::EarlyTwoHold, "early_two_hold", 2)),
        "early_name_hold" => Some((DesyncStrategy::EarlyNameHold, "early_name_hold", 2)),
        "tlsrec_micro_16" => Some((DesyncStrategy::TlsRecMicro16, "tlsrec_micro_16", 1)),
        "tlsrec_micro_sni_oob" => {
            Some((DesyncStrategy::TlsRecMicroSniOob, "tlsrec_micro_sni_oob", 1))
        }
        "disorder_sni_hold" => Some((DesyncStrategy::DisorderSniHold, "disorder_sni_hold", 1)),
        "fake_ttl_early_name" => Some((DesyncStrategy::FakeTtlEarlyName, "fake_ttl_early_name", 2)),
        "early_two_oob" => Some((DesyncStrategy::EarlyTwoOob, "early_two_oob", 2)),
        "tlsrec_micro_8" => Some((DesyncStrategy::TlsRecMicro8, "tlsrec_micro_8", 1)),
        "tlsrec_rand_micro" => Some((DesyncStrategy::TlsRecRandMicro, "tlsrec_rand_micro", 1)),
        "tlsrec_sni_split_hold" => Some((
            DesyncStrategy::TlsRecSniSplitHold,
            "tlsrec_sni_split_hold",
            2,
        )),
        "fake_ttl_micro_sni" => Some((DesyncStrategy::FakeTtlMicroSni, "fake_ttl_micro_sni", 2)),
        "stms_tiny_split" => Some((DesyncStrategy::StmsTinySplit, "stms_tiny_split", 1)),
        "disorder_early_two_oob" => Some((
            DesyncStrategy::DisorderEarlyTwoOob,
            "disorder_early_two_oob",
            1,
        )),
        "http_host_micro_split" => Some((
            DesyncStrategy::HttpHostMicroSplit,
            "http_host_micro_split",
            1,
        )),
        "raw_multisplit" | "raw_multi_split" => {
            Some((DesyncStrategy::RawMultiSplitSni, "raw_multisplit", 3))
        }
        "mss_split" => Some((DesyncStrategy::MssSplitSni, "mss_split", 2)),
        "split1_oob_sni" => Some((DesyncStrategy::Split1OobSni, "split1_oob_sni", 2)),
        "split1_disorder_sni" => {
            Some((DesyncStrategy::Split1DisorderSni, "split1_disorder_sni", 2))
        }
        "disorder1_tlsrec_sni" => Some((
            DesyncStrategy::Disorder1TlsRecSni,
            "disorder1_tlsrec_sni",
            2,
        )),
        "host_fake_split" => Some((DesyncStrategy::HostFakeSplit, "host_fake_split", 2)),
        "fake_ttl3_tlsrec_oob" => {
            Some((DesyncStrategy::FakeTtl3TlsRecOob, "fake_ttl3_tlsrec_oob", 2))
        }
        "multi_disorder_sni" => Some((DesyncStrategy::MultiDisorderSni, "multi_disorder_sni", 1)),
        "winclamp_mss_disorder" => Some((
            DesyncStrategy::WinClampMssDisorder,
            "winclamp_mss_disorder",
            1,
        )),
        "split" => Some((DesyncStrategy::MultiSplitSniTlsRec, "split", 1)),
        "raw_oob" => Some((DesyncStrategy::RawOobSni, "raw_oob", 1)),
        "raw_disorder" => Some((DesyncStrategy::RawDisorderSni, "raw_disorder", 0)),
        "disorder" => Some((DesyncStrategy::DisorderTlsRec, "disorder", 0)),
        "oob" => Some((DesyncStrategy::OobTlsRec, "oob", 0)),
        "disoob" | "dis_oob" => Some((DesyncStrategy::DisOobTlsRec, "disoob", 0)),
        "oob_pos1" => Some((DesyncStrategy::OobPos1, "oob_pos1", 1)),
        "fake_ttl_tlsrec" => Some((DesyncStrategy::FakeTtlTlsRec, "fake_ttl_tlsrec", 2)),
        "fake_ttl_oob" => Some((DesyncStrategy::FakeTtlOob, "fake_ttl_oob", 2)),
        "fake_ttl_whitelist" => Some((DesyncStrategy::FakeTtlWhitelist, "fake_ttl_whitelist", 3)),
        "hybrid_tlsrec_oob" => Some((DesyncStrategy::HybridTlsRecOob, "hybrid_tlsrec_oob", 2)),
        "hybrid_mss_oob" => Some((DesyncStrategy::HybridMssOob, "hybrid_mss_oob", 2)),
        "hybrid_disorder_tlsrec" => Some((
            DesyncStrategy::HybridDisorderMultiTlsRec,
            "hybrid_disorder_tlsrec",
            0,
        )),
        "oob_multisplit" => Some((DesyncStrategy::OobMultiSplit, "oob_multisplit", 1)),
        "ttl2_disorder_mss" => Some((DesyncStrategy::Ttl2DisorderMss, "ttl2_disorder_mss", 1)),
        "ttl3_disorder_oob" => Some((DesyncStrategy::Ttl3DisorderOob, "ttl3_disorder_oob", 0)),
        "tlsrec_ver_fuzz" => Some((DesyncStrategy::TlsRecVerFuzzSni, "tlsrec_ver_fuzz", 0)),
        "sni_micro_ladder" => Some((DesyncStrategy::SniMicroLadder, "sni_micro_ladder", 1)),
        "hybrid_winclamp_oob" => {
            Some((DesyncStrategy::HybridWinClampOob, "hybrid_winclamp_oob", 0))
        }
        _ => None,
    }
}

pub(super) fn rank_winning_strategy(
    wins: HashMap<&'static str, (u32, u64)>,
    penalized: &BTreeMap<String, Vec<String>>,
    category: &str,
) -> Option<(DesyncStrategy, &'static str)> {
    let (best_name, _) =
        wins.into_iter()
            .max_by(|(name_a, (cnt_a, rtt_a)), (name_b, (cnt_b, rtt_b))| {
                let avg_a = (rtt_a / u64::from((*cnt_a).max(1))) as u32;
                let avg_b = (rtt_b / u64::from((*cnt_b).max(1))) as u32;
                let pen_a = is_strategy_penalized(penalized, category, name_a);
                let pen_b = is_strategy_penalized(penalized, category, name_b);
                let score_a = effective_rank_score_ms(name_a, avg_a, pen_a);
                let score_b = effective_rank_score_ms(name_b, avg_b, pen_b);
                let bias_a = canonical_strategy_info(name_a)
                    .map(|(_, _, b)| b)
                    .unwrap_or(0);
                let bias_b = canonical_strategy_info(name_b)
                    .map(|(_, _, b)| b)
                    .unwrap_or(0);
                pen_b
                    .cmp(&pen_a)
                    .then_with(|| cnt_a.cmp(cnt_b))
                    .then_with(|| score_b.cmp(&score_a))
                    .then_with(|| bias_a.cmp(&bias_b))
                    .then_with(|| strategy_order_rank(name_b).cmp(&strategy_order_rank(name_a)))
                    .then_with(|| name_b.cmp(name_a))
            })?;
    canonical_strategy_info(best_name).map(|(strat, canon, _)| (strat, canon))
}
