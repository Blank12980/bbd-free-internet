use crate::local_compat::{
    effective_whitelisted_snis, measure_and_verify_fake_ttl, strategy_family, strategy_name,
    DesyncStrategy, ObservedFailureKind, StrategyFamily, WAVE1_STRATEGIES, WAVE2_STRATEGIES,
};
use bootfi_model::{
    AvailabilityDiagMode, BlockRootCause, DomainStrategyMethod, ServiceCheckStatus,
};
use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::task::JoinSet;

use super::direct_helpers::*;
use super::penalty_scope;
use super::stages_init::{DiagRunCtx, Stage1State};
use super::strategy_select::*;
use super::targets::*;
use super::wave::*;

pub(super) fn classify_target_failure_kind(out: &DirectStageOutcome) -> ObservedFailureKind {
    if out.report.status == ServiceCheckStatus::DpiThrottle16k
        || out.report.root_cause == BlockRootCause::PathDpi16kThrottle
    {
        return ObservedFailureKind::MidstreamStall;
    }
    if out.report.status == ServiceCheckStatus::IpTcpBlocked {
        return ObservedFailureKind::TcpConnectFailed;
    }
    let detail_lower = out
        .report
        .detail
        .as_deref()
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    if detail_lower.contains("reset") || detail_lower.contains("rst") {
        ObservedFailureKind::HandshakeRst
    } else {
        ObservedFailureKind::SilentDrop
    }
}

/// Groups targets by `(failure_kind, is_ipv6, cdn_affinity)` so cooperative catalogue splitting
/// pairs compatible hosts together first (Stage 2.1).
fn target_group_key(
    spec: &DynTargetSpec,
    out: &DirectStageOutcome,
) -> (ObservedFailureKind, bool, &'static str) {
    let kind = classify_target_failure_kind(out);
    let is_v6 = out.resolved_ip.is_some_and(|ip| ip.is_ipv6());
    let host_l = spec.host.to_ascii_lowercase();
    let cdn = if host_l.contains("youtube")
        || host_l.contains("googlevideo")
        || host_l.contains("ytimg")
        || host_l.contains("googleapis")
    {
        "google"
    } else if host_l.contains("discord") {
        "cloudflare_discord"
    } else if host_l.contains("whatsapp")
        || host_l.contains("instagram")
        || host_l.contains("facebook")
        || host_l.contains("fbcdn")
    {
        "meta"
    } else if host_l.contains("telegram") {
        "telegram"
    } else {
        "general"
    };
    (kind, is_v6, cdn)
}

fn ip_prefix_bucket(ip: IpAddr) -> String {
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

pub(super) async fn run_stage3_wave1(
    ctx: &DiagRunCtx<'_>,
    s1: &Stage1State,
    outcomes: &mut [Option<(DynTargetSpec, DirectStageOutcome)>],
    pending_dpi_indices: &mut Vec<usize>,
) {
    let req = ctx.req;
    let protector = &ctx.protector;
    let progress = &ctx.progress;
    let cancel = &ctx.cancel;
    let hard_deadline = ctx.hard_deadline;
    let started = ctx.started;
    let sem = &ctx.sem;
    let _working_doh = &s1.working_doh;
    let _base_internet_ok = s1.base_internet_ok;
    let _total_targets = s1.total_targets;
    let flags = req.compat_profile.effective_search_flags();
    let tls_timeout = Duration::from_millis(if req.mode == AvailabilityDiagMode::Quick {
        1800
    } else {
        2100
    });

    // Stage 3: Cooperative diverse catalogue search across grouped DPI targets (Stages 2.1–2.5, 3.1–3.3, 4.1).
    let wave1_rem = hard_deadline
        .saturating_duration_since(tokio::time::Instant::now())
        .min(Duration::from_millis(if flags.cooperative_autotune {
            6500
        } else {
            4500
        }));
    if !pending_dpi_indices.is_empty() && !cancel.load(Ordering::Relaxed) && !wave1_rem.is_zero() {
        emit_stage_progress(progress, "wave1", 42, started, None, None);

        // Stage 4.1: Measure hop distance once per unique IP prefix when FakeTtl is eligible.
        if flags.whitelisted_fake_ttl {
            let mut prefix_ips: Vec<(String, IpAddr, u16)> = Vec::new();
            let mut seen_prefixes = HashSet::new();
            for &idx in pending_dpi_indices.iter() {
                if let Some((spec, out)) = outcomes[idx].as_ref() {
                    if let Some(ip) = out.resolved_ip {
                        let bucket = ip_prefix_bucket(ip);
                        if seen_prefixes.insert(bucket.clone()) {
                            prefix_ips.push((bucket, ip, out.port_override.unwrap_or(spec.port)));
                        }
                    }
                }
            }
            let mut ttl_set = JoinSet::new();
            for (bucket, ip, port) in prefix_ips.into_iter().take(4) {
                let prot = Arc::clone(protector);
                ttl_set.spawn(async move {
                    let measured = measure_and_verify_fake_ttl(
                        ip,
                        port,
                        prot.as_ref(),
                        Duration::from_millis(750),
                    )
                    .await
                    .map(|(_, safe_ttl)| safe_ttl);
                    (bucket, measured)
                });
            }
            while let Some(Ok((bucket, measured))) = ttl_set.join_next().await {
                ctx.measured_ttls.lock().insert(bucket, measured);
            }
        }

        let mut all_catalogue: Vec<DesyncStrategy> =
            Vec::with_capacity(WAVE1_STRATEGIES.len() + WAVE2_STRATEGIES.len());
        all_catalogue.extend_from_slice(&WAVE1_STRATEGIES);
        if flags.cooperative_autotune {
            for &s in &WAVE2_STRATEGIES {
                if !all_catalogue.contains(&s) {
                    all_catalogue.push(s);
                }
            }
        }

        // Group pending targets by (failure_kind, is_ipv6, cdn_affinity) for cooperative splitting.
        let mut groups: BTreeMap<(ObservedFailureKind, bool, &'static str), Vec<usize>> =
            BTreeMap::new();
        for &idx in pending_dpi_indices.iter() {
            if let Some((spec, out)) = outcomes[idx].as_ref() {
                groups
                    .entry(target_group_key(spec, out))
                    .or_default()
                    .push(idx);
            }
        }

        let scores_snapshot = ctx.score_table.lock().clone();
        let mut wave1_set = JoinSet::new();
        let mut group_by_idx: BTreeMap<usize, (ObservedFailureKind, bool, &'static str)> =
            BTreeMap::new();

        for (gkey, member_indices) in &groups {
            let (failure_kind, _, _) = *gkey;
            let ordered_all = diverse_catalogue_ordered(
                &all_catalogue,
                &scores_snapshot,
                flags.failure_action_routing.then_some(failure_kind),
                req.compat_profile.tls_record_split,
            );
            let group_len = member_indices.len().max(1);
            for (pos, &idx) in member_indices.iter().enumerate() {
                group_by_idx.insert(idx, *gkey);
                if let Some((spec, out)) = outcomes[idx].as_ref() {
                    let measured_fake_ttl = out
                        .resolved_ip
                        .and_then(|ip| ctx.measured_ttls.lock().get(&ip_prefix_bucket(ip)).copied())
                        .flatten();
                    let server_too_close_for_fake_ttl = out.resolved_ip.is_some_and(|ip| {
                        ctx.measured_ttls
                            .lock()
                            .get(&ip_prefix_bucket(ip))
                            .is_some_and(Option::is_none)
                            && !crate::local_compat::is_loopback_ip(ip)
                    });
                    // Divide the ordered diverse catalogue across targets in the same group (Stage 2.1).
                    let is_allowed_cand = |s: &DesyncStrategy| {
                        let fake_disallowed = server_too_close_for_fake_ttl
                            && strategy_family(*s) == StrategyFamily::FakeTtl;
                        !fake_disallowed
                            && !is_strategy_penalized(
                                &req.penalized_strategies,
                                penalty_scope(spec),
                                strategy_name(*s),
                            )
                    };
                    let slice: Vec<DesyncStrategy> = if flags.cooperative_autotune && group_len > 1
                    {
                        ordered_all
                            .iter()
                            .skip(pos)
                            .step_by(group_len)
                            .copied()
                            .filter(is_allowed_cand)
                            .collect()
                    } else {
                        ordered_all
                            .iter()
                            .copied()
                            .filter(is_allowed_cand)
                            .take(if flags.cooperative_autotune { 18 } else { 12 })
                            .collect()
                    };
                    if slice.is_empty() {
                        continue;
                    }
                    let spec_c = spec.clone();
                    let primary_ip = out.resolved_ip;
                    let ws_eps = out.ws_endpoints.clone();
                    let port_ov = out.port_override;
                    let ws_path_c = out.ws_request_path.clone();
                    let ws_hdr_c = out.ws_target_hdr.clone();
                    let mut compat_c = req.compat_profile.clone();
                    if let Some(fttl) = measured_fake_ttl {
                        compat_c.fake_ttl = fttl;
                    }
                    let tcp_rtt_ms = out.report.tcp_rtt_ms;
                    let sem_c = Arc::clone(sem);
                    let prot_c = Arc::clone(protector);
                    let cancel_c = Arc::clone(cancel);
                    let opts = WaveRunOptions {
                        tcp_rtt_ms,
                        use_rtt_timeout: flags.rtt_adaptive_timeout,
                        two_stage: flags.two_stage_verify,
                        check_pq_hello: flags.pq_client_hello_probe,
                        // Single-target groups confirm on the same target; multi-target groups
                        // confirm on sibling targets below!
                        confirm_winner_twice: flags.two_stage_verify && group_len == 1,
                    };
                    wave1_set.spawn(async move {
                        let wres = run_target_strategy_wave_ex(
                            StrategyWaveReq {
                                spec: spec_c,
                                primary_ip,
                                ws_endpoints: ws_eps,
                                port_override: port_ov,
                                ws_request_path: ws_path_c,
                                ws_target_hdr: ws_hdr_c,
                                wave: &slice,
                                max_wins_needed: 2,
                                wave_budget: wave1_rem,
                                tls_timeout,
                                compat: compat_c,
                                sem: sem_c,
                                cancel: cancel_c,
                            },
                            opts,
                            prot_c,
                        )
                        .await;
                        (idx, failure_kind, wres)
                    });
                }
            }
        }

        let mut still_blocked = Vec::new();
        for &idx in pending_dpi_indices.iter() {
            if let Some((spec, _)) = outcomes[idx].as_ref() {
                let all_w1_penalized = WAVE1_STRATEGIES.iter().all(|s| {
                    is_strategy_penalized(
                        &req.penalized_strategies,
                        penalty_scope(spec),
                        strategy_name(*s),
                    )
                });
                if all_w1_penalized {
                    still_blocked.push(idx);
                }
            }
        }
        let w1_total = pending_dpi_indices.len().max(1);
        let mut w1_done = 0usize;
        let mut group_winners: BTreeMap<
            (ObservedFailureKind, bool, &'static str),
            Vec<DesyncStrategy>,
        > = BTreeMap::new();

        while let Some(res) = wave1_set.join_next().await {
            if let Ok((idx, failure_kind, wres)) = res {
                w1_done += 1;
                ctx.record_probe_outcomes(failure_kind, &wres.results);
                if let Some((spec, out)) = outcomes[idx].as_mut() {
                    out.report.strategies.extend(wres.results);
                    out.report
                        .strategies
                        .sort_by_key(|r| strategy_order_rank(&r.strategy));
                    if let Some((rc, http_status, retry_after, detail)) = wres.service_response {
                        apply_service_response_to_outcome(
                            out,
                            rc,
                            http_status,
                            retry_after,
                            detail,
                        );
                        emit_target_progress(
                            progress,
                            "wave1",
                            42 + ((w1_done * 20) / w1_total) as u8,
                            started,
                            spec,
                            "service_unavailable",
                            &out.report,
                        );
                    } else if let Some((strat, _rc, detail)) = wres.combo_geo_desync {
                        out.needs_desync = false;
                        out.needs_geo_ip_bypass = true;
                        out.combo_desync = Some(strat);
                        out.report.status = ServiceCheckStatus::BothPathAndGeoBlocked;
                        out.report.root_cause = BlockRootCause::BothPathAndService;
                        out.report.best_desync = Some(strategy_name(strat).to_string());
                        out.report.detail = Some(format!(
                            "DPI unlocked ({}) -> {detail}",
                            strategy_name(strat)
                        ));
                        emit_target_progress(
                            progress,
                            "wave1",
                            42 + ((w1_done * 20) / w1_total) as u8,
                            started,
                            spec,
                            "probing",
                            &out.report,
                        );
                    } else if let Some(ref b) = pick_best_from_results_with_penalty(
                        &out.report.strategies,
                        &req.penalized_strategies,
                        penalty_scope(spec),
                    ) {
                        out.report.status = ServiceCheckStatus::OkWithDesync;
                        out.report.best_desync = Some(b.clone());
                        out.report.winning_method = Some(if spec.check_ws_upgrade {
                            DomainStrategyMethod::TelegramWs
                        } else {
                            DomainStrategyMethod::DpiDesync
                        });
                        out.report.detail = Some(format!("Bypassed with {b}"));
                        out.needs_desync = false;
                        apply_winning_measurement(&mut out.report, b, wres.endpoints);
                        if b == "fake_ttl_whitelist" {
                            let snis =
                                effective_whitelisted_snis(&req.compat_profile.fake_sni_whitelist);
                            if let Some(first) = snis.first() {
                                *ctx.recommended_fake_sni.lock() = Some(first.clone());
                            }
                        }
                        if let (Some(&gkey), Some(strat)) = (
                            group_by_idx.get(&idx),
                            crate::diag_l7::parse_desync_strategy_name(b),
                        ) {
                            let list = group_winners.entry(gkey).or_default();
                            if !list.contains(&strat) {
                                list.push(strat);
                            }
                        }
                        emit_target_progress(
                            progress,
                            "wave1",
                            42 + ((w1_done * 20) / w1_total) as u8,
                            started,
                            spec,
                            "ok_desync",
                            &out.report,
                        );
                    } else {
                        still_blocked.push(idx);
                        emit_target_progress(
                            progress,
                            "wave1",
                            42 + ((w1_done * 20) / w1_total) as u8,
                            started,
                            spec,
                            "probing",
                            &out.report,
                        );
                    }
                }
            }
        }

        // Stage 2.1 + 2.3: Cross-verify any winning strategy discovered by a group member on the
        // remaining still-blocked targets in the same group before escalating to Wave 2!
        let verify_rem = hard_deadline
            .saturating_duration_since(tokio::time::Instant::now())
            .min(Duration::from_millis(2400));
        if flags.cooperative_autotune
            && !still_blocked.is_empty()
            && !group_winners.is_empty()
            && !cancel.load(Ordering::Relaxed)
            && verify_rem >= Duration::from_millis(500)
        {
            let mut cross_set = JoinSet::new();
            for &idx in &still_blocked {
                let Some(&gkey) = group_by_idx.get(&idx) else {
                    continue;
                };
                let Some(winners_for_group) = group_winners.get(&gkey) else {
                    continue;
                };
                if let Some((spec, out)) = outcomes[idx].as_ref() {
                    let candidates: Vec<DesyncStrategy> = winners_for_group
                        .iter()
                        .copied()
                        .filter(|s| {
                            !out.report
                                .strategies
                                .iter()
                                .any(|r| r.strategy == strategy_name(*s))
                        })
                        .take(2)
                        .collect();
                    if candidates.is_empty() {
                        continue;
                    }
                    let spec_c = spec.clone();
                    let primary_ip = out.resolved_ip;
                    let ws_eps = out.ws_endpoints.clone();
                    let port_ov = out.port_override;
                    let ws_path_c = out.ws_request_path.clone();
                    let ws_hdr_c = out.ws_target_hdr.clone();
                    let compat_c = req.compat_profile.clone();
                    let sem_c = Arc::clone(sem);
                    let prot_c = Arc::clone(protector);
                    let cancel_c = Arc::clone(cancel);
                    let fk = gkey.0;
                    cross_set.spawn(async move {
                        let wres = run_target_strategy_wave(
                            StrategyWaveReq {
                                spec: spec_c,
                                primary_ip,
                                ws_endpoints: ws_eps,
                                port_override: port_ov,
                                ws_request_path: ws_path_c,
                                ws_target_hdr: ws_hdr_c,
                                wave: &candidates,
                                max_wins_needed: 1,
                                wave_budget: verify_rem,
                                tls_timeout,
                                compat: compat_c,
                                sem: sem_c,
                                cancel: cancel_c,
                            },
                            prot_c,
                        )
                        .await;
                        (idx, fk, wres)
                    });
                }
            }
            while let Some(Ok((idx, fk, wres))) = cross_set.join_next().await {
                ctx.record_probe_outcomes(fk, &wres.results);
                if let Some((spec, out)) = outcomes[idx].as_mut() {
                    out.report.strategies.extend(wres.results);
                    out.report
                        .strategies
                        .sort_by_key(|r| strategy_order_rank(&r.strategy));
                    if let Some(ref b) = pick_best_from_results_with_penalty(
                        &out.report.strategies,
                        &req.penalized_strategies,
                        penalty_scope(spec),
                    ) {
                        out.report.status = ServiceCheckStatus::OkWithDesync;
                        out.report.best_desync = Some(b.clone());
                        out.report.winning_method = Some(if spec.check_ws_upgrade {
                            DomainStrategyMethod::TelegramWs
                        } else {
                            DomainStrategyMethod::DpiDesync
                        });
                        out.report.detail = Some(format!("Bypassed with {b} (verified)"));
                        out.needs_desync = false;
                        apply_winning_measurement(&mut out.report, b, wres.endpoints);
                        emit_target_progress(
                            progress,
                            "wave1",
                            62,
                            started,
                            spec,
                            "ok_desync",
                            &out.report,
                        );
                    }
                }
            }
            still_blocked.retain(|&idx| {
                outcomes[idx]
                    .as_ref()
                    .is_some_and(|(_, out)| out.needs_desync)
            });
        }

        for &idx in pending_dpi_indices.iter() {
            if let Some((_, out)) = outcomes[idx].as_ref() {
                ctx.partial_state.lock().upsert_target(out.report.clone());
            }
        }
        *pending_dpi_indices = still_blocked;
    }

    // For Telegram, a passing WebSocket gateway legitimately bypasses raw DC IP blocks.
    let telegram_ws_passing = outcomes.iter().flatten().any(|(spec, out)| {
        spec.category == "telegram"
            && spec.check_ws_upgrade
            && matches!(
                out.report.status,
                ServiceCheckStatus::OkDirect | ServiceCheckStatus::OkWithDesync
            )
    });
    if telegram_ws_passing {
        pending_dpi_indices.retain(|&idx| {
            outcomes[idx]
                .as_ref()
                .is_some_and(|(spec, _)| spec.category != "telegram")
        });
    }
}
