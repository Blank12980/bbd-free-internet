//! Live explicit `TcpDesyncMode` (and per-SNI override) connection handler (Stage 1.5).
//! Uses the exact same shared `wait_and_claim_next` catalogue coordinator and `tcp_compat_race`
//! hedged race helper as AUTO mode — trying the configured explicit strategy first until it fails,
//! then seamlessly searching all 49 strategies across all 6 families without any hardcoded list.

use bootfi_model::{FailureClass, TcpDesyncMode, TransportProto};
use bootfi_policy::{Clock, SystemClock};
use bootfi_transport::{
    resolve_strategy, restore_tcp_window_clamp, strategy_name, strategy_tcp_mss,
    strategy_tcp_window_clamp, write_tcp_initial_with_strategy, DesyncStrategy, HostClaimReq,
    ObservedFailureKind, AUTO_CHAIN, WIN_CLAMP_RESTORE_BYTES,
};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::health_and_policy::*;
use super::pumps::*;
use super::tcp_compat_flow::*;
use super::tcp_compat_race::*;
use super::tcp_compat_tg_wa::*;
use super::types::*;

const MAX_EXPLICIT_ATTEMPTS_PER_FLOW: usize = 10;

pub(super) async fn run_explicit_desync_mode(
    st: CompatPhaseState,
    effective_mode: TcpDesyncMode,
    inband_proto: bootfi_model::IrProtocolContext,
    inband_host: &str,
    cache_key: Option<&str>,
) {
    let CompatPhaseState {
        node,
        compat,
        eff_family,
        dst_sa,
        app_pkg,
        domain_rule_id,
        effective_host,
        is_tls_hello,
        is_plain_http,
        is_tg_dc,
        svc_cat,
        sni_group,
        prefer_direct,
        quality,
        attempt_timeout,
        started,
        pre_up_bytes,
        client_done,
        initial,
        protector,
        desync_cache,
        tg_ws_cache,
        gfe_cache,
        mut to_upstream_rx,
        from_upstream_tx,
        wake,
        tel_tx,
        sid,
        ngen,
        pver,
    } = st;
    let _ = (
        app_pkg,
        domain_rule_id,
        sni_group,
        &tg_ws_cache,
        prefer_direct,
    );

    let flags = compat.effective_search_flags();
    let allow_tls_rec = compat.tls_record_split && is_tls_hello;
    let is_v6 = dst_sa.ip().is_ipv6();
    let explicit_strat = resolve_strategy(effective_mode, None);
    let explicit_strat_name = strategy_name(explicit_strat).to_string();
    let host_key_buf = dst_sa.ip().to_string();
    let host_key = effective_host
        .as_deref()
        .or(cache_key)
        .unwrap_or(host_key_buf.as_str());

    // Non-TLS or non-standalone ClientHello: never replay client bytes on a second TCP socket.
    if !is_tls_hello || !bootfi_transport::standalone_client_hello(&initial) {
        let eff_compat = effective_compat_for_strategy(
            &compat,
            &desync_cache,
            ngen,
            dst_sa.ip(),
            Some(explicit_strat),
        );
        let explicit_mss = strategy_tcp_mss(explicit_strat, &eff_compat);
        let explicit_win_clamp = strategy_tcp_window_clamp(explicit_strat);
        match connect_tcp_with_fallbacks(TcpFallbackDialOpts {
            dst_sa,
            attempt_timeout,
            protector: &protector,
            tcp_mss: explicit_mss,
            tcp_window_clamp: explicit_win_clamp,
            is_tg_dc,
            sni_host: effective_host.as_deref(),
            gfe_cache: &gfe_cache,
            ngen,
        })
        .await
        {
            Ok(mut s) => {
                let tcp_rtt_ms = read_socket_rtt_ms(&s);
                if write_tcp_initial_with_strategy(
                    &mut s,
                    &initial,
                    &eff_compat,
                    Some(explicit_strat),
                )
                .await
                .is_err()
                {
                    let _ = from_upstream_tx.send(Vec::new()).await;
                    wake.notify_one();
                    emit_service_health_update(
                        &tel_tx,
                        EmitServiceHealthInput {
                            epoch: (ngen, pver),
                            service_category: svc_cat,
                            strategy_name: Some(explicit_strat_name.clone()),
                            failed_explicit_strategy: Some(explicit_strat_name),
                            down_bytes: 0,
                            midstream_stall: false,
                            used_fallback: false,
                            failure: Some(FailureClass::Network),
                        },
                    )
                    .await;
                    let _ = tel_tx
                        .send(TelemetryMsg::FlowOutcome {
                            node_id: node.id,
                            session_id: sid,
                            net_gen: ngen,
                            policy_ver: pver,
                            proto: TransportProto::Tcp,
                            family: eff_family,
                            quality,
                            rtt_ms: None,
                            jitter_ms: None,
                            up_bytes: pre_up_bytes,
                            down_bytes: 0,
                            is_one_way: false,
                            failure: Some(FailureClass::Network),
                        })
                        .await;
                    return;
                }
                if client_done {
                    let _ = s.shutdown().await;
                }
                let mut initial_down_bytes = 0u64;
                let mut pending_clamp = explicit_win_clamp.map(|_| WIN_CLAMP_RESTORE_BYTES as u64);
                let mut prefix = Vec::new();
                if explicit_win_clamp.is_some() {
                    let mut first_rx = vec![0u8; 16_384];
                    match tokio::time::timeout(Duration::from_millis(2000), s.read(&mut first_rx))
                        .await
                    {
                        Ok(Ok(n)) if n > 0 => {
                            if n >= WIN_CLAMP_RESTORE_BYTES {
                                restore_tcp_window_clamp(&s);
                                pending_clamp = None;
                            }
                            initial_down_bytes = n as u64;
                            prefix.extend_from_slice(&first_rx[..n]);
                            if from_upstream_tx.send(first_rx[..n].to_vec()).await.is_err() {
                                let _ = tel_tx
                                    .send(TelemetryMsg::FlowOutcome {
                                        node_id: node.id,
                                        session_id: sid,
                                        net_gen: ngen,
                                        policy_ver: pver,
                                        proto: TransportProto::Tcp,
                                        family: eff_family,
                                        quality,
                                        rtt_ms: None,
                                        jitter_ms: None,
                                        up_bytes: pre_up_bytes,
                                        down_bytes: initial_down_bytes,
                                        is_one_way: false,
                                        failure: Some(FailureClass::ClientCancelled),
                                    })
                                    .await;
                                return;
                            }
                            wake.notify_one();
                        }
                        Ok(Ok(_)) => {
                            let _ = from_upstream_tx.send(Vec::new()).await;
                            wake.notify_one();
                            let _ = tel_tx
                                .send(TelemetryMsg::FlowOutcome {
                                    node_id: node.id,
                                    session_id: sid,
                                    net_gen: ngen,
                                    policy_ver: pver,
                                    proto: TransportProto::Tcp,
                                    family: eff_family,
                                    quality,
                                    rtt_ms: None,
                                    jitter_ms: None,
                                    up_bytes: pre_up_bytes,
                                    down_bytes: 0,
                                    is_one_way: false,
                                    failure: None,
                                })
                                .await;
                            return;
                        }
                        Ok(Err(_)) => {
                            let _ = from_upstream_tx.send(Vec::new()).await;
                            wake.notify_one();
                            let _ = tel_tx
                                .send(TelemetryMsg::FlowOutcome {
                                    node_id: node.id,
                                    session_id: sid,
                                    net_gen: ngen,
                                    policy_ver: pver,
                                    proto: TransportProto::Tcp,
                                    family: eff_family,
                                    quality,
                                    rtt_ms: None,
                                    jitter_ms: None,
                                    up_bytes: pre_up_bytes,
                                    down_bytes: 0,
                                    is_one_way: false,
                                    failure: Some(FailureClass::Network),
                                })
                                .await;
                            return;
                        }
                        Err(_) => {}
                    }
                }
                let rtt = started.elapsed().as_millis() as u32;
                let mut http_sample = Vec::new();
                let report = pump_tcp_stream_detailed(
                    &mut s,
                    &mut to_upstream_rx,
                    &from_upstream_tx,
                    &wake,
                    TcpPumpOpts {
                        compat: None,
                        first_write: false,
                        initial_up: pre_up_bytes,
                        initial_down: initial_down_bytes,
                        restore_clamp_at_bytes: pending_clamp,
                        enable_16k_stall_watchdog: is_tls_hello,
                        idle_timeout: if is_tls_hello {
                            TCP_READ_IDLE_TIMEOUT
                        } else {
                            TCP_CHAT_IDLE_TIMEOUT
                        },
                        is_video_quality: quality == bootfi_model::QualityProfile::Video,
                    },
                    TcpDetailedPumpCtx {
                        down_prefix: &prefix,
                        is_tls: is_tls_hello,
                        tcp_rtt_ms,
                        traffic_monitor: Some(&gfe_cache.traffic_monitor),
                        first_down_sample: is_plain_http.then_some(&mut http_sample),
                        stall_timeout_override: None,
                    },
                )
                .await;
                let idx_opt = AUTO_CHAIN.iter().position(|&st| st == explicit_strat);
                apply_post_pump_outcomes(
                    report,
                    &http_sample,
                    idx_opt,
                    Some(explicit_strat),
                    tcp_rtt_ms,
                    rtt,
                    PumpFinalizeCtx {
                        node_id: node.id,
                        eff_family,
                        dst_ip: dst_sa.ip(),
                        is_tls_hello,
                        is_plain_http,
                        allow_tls_rec,
                        nano_live_enabled: flags.nano_live_enabled,
                        svc_cat,
                        host_key: Some(host_key),
                        effective_host: effective_host.as_deref(),
                        inband_host,
                        inband_proto,
                        initial: &initial,
                        quality,
                        started,
                        pre_up_bytes,
                        used_fallback: false,
                        explicit_mode_info: Some((
                            String::new(),
                            explicit_strat_name,
                            Some(explicit_strat),
                        )),
                        desync_cache: &desync_cache,
                        gfe_cache: &gfe_cache,
                        to_upstream_rx: &mut to_upstream_rx,
                        from_upstream_tx: &from_upstream_tx,
                        wake: &wake,
                        tel_tx: &tel_tx,
                        sid,
                        ngen,
                        pver,
                    },
                )
                .await;
            }
            Err(e) => {
                let _ = from_upstream_tx.send(Vec::new()).await;
                wake.notify_one();
                let fc = e.failure_class();
                emit_service_health_update(
                    &tel_tx,
                    EmitServiceHealthInput {
                        epoch: (ngen, pver),
                        service_category: svc_cat,
                        strategy_name: Some(explicit_strat_name.clone()),
                        failed_explicit_strategy: Some(explicit_strat_name),
                        down_bytes: 0,
                        midstream_stall: false,
                        used_fallback: false,
                        failure: Some(fc),
                    },
                )
                .await;
                let _ = tel_tx
                    .send(TelemetryMsg::FlowOutcome {
                        node_id: node.id,
                        session_id: sid,
                        net_gen: ngen,
                        policy_ver: pver,
                        proto: TransportProto::Tcp,
                        family: eff_family,
                        quality,
                        rtt_ms: None,
                        jitter_ms: None,
                        up_bytes: pre_up_bytes,
                        down_bytes: 0,
                        is_one_way: false,
                        failure: Some(fc),
                    })
                    .await;
            }
        }
        return;
    }

    // Standalone TLS ClientHello: Stage 1.5 unified shared search starting with explicit strategy
    // (or a previously confirmed fallback for this host), searching the full 49-strategy catalog.
    let flow_cache_key = format!(
        "{}|{}|{:?}",
        effective_host.as_deref().unwrap_or_default(),
        dst_sa.ip(),
        effective_mode
    );
    let cached_fb = desync_cache.explicit_fallback(ngen, &flow_cache_key);
    let preferred_first = match cached_fb {
        Some(Some(fb_strat)) => Some(fb_strat),
        Some(None) => None,
        None => Some(explicit_strat),
    };
    let mut try_direct_first = matches!(cached_fb, Some(None));
    let mut tried_direct = false;

    let claim_req = HostClaimReq {
        net_gen: ngen,
        ip: dst_sa.ip(),
        key: Some(host_key),
        category: svc_cat,
        allow_tls_rec,
        preferred_first,
    };

    let mut tried: Vec<DesyncStrategy> = Vec::with_capacity(MAX_EXPLICIT_ATTEMPTS_PER_FLOW);
    let mut last_failure = Some(FailureClass::NodeUnavailable);
    let mut saw_tls_fatal = false;
    let mut attempt_num = 0usize;

    while attempt_num < MAX_EXPLICIT_ATTEMPTS_PER_FLOW {
        if from_upstream_tx.is_closed() {
            let _ = tel_tx
                .send(TelemetryMsg::FlowOutcome {
                    node_id: node.id,
                    session_id: sid,
                    net_gen: ngen,
                    policy_ver: pver,
                    proto: TransportProto::Tcp,
                    family: eff_family,
                    quality,
                    rtt_ms: None,
                    jitter_ms: None,
                    up_bytes: pre_up_bytes,
                    down_bytes: 0,
                    is_one_way: false,
                    failure: Some(FailureClass::ClientCancelled),
                })
                .await;
            return;
        }

        let (idx_opt, strat_opt, claim_opt) =
            if (try_direct_first || saw_tls_fatal) && !tried_direct {
                try_direct_first = false;
                tried_direct = true;
                if !desync_cache
                    .wait_for_host_handshake_slot(ngen, is_v6, Some(host_key))
                    .await
                {
                    break;
                }
                (None, None, None)
            } else if let Some(guard) = desync_cache.wait_and_claim_next(&claim_req, &tried).await {
                let idx = guard.index();
                let strat = guard.strategy();
                tried.push(strat);
                (Some(idx), Some(strat), Some(guard))
            } else if !tried_direct {
                tried_direct = true;
                if !desync_cache
                    .wait_for_host_handshake_slot(ngen, is_v6, Some(host_key))
                    .await
                {
                    break;
                }
                (None, None, None)
            } else {
                break;
            };

        let eff_compat =
            effective_compat_for_strategy(&compat, &desync_cache, ngen, dst_sa.ip(), strat_opt);
        let mss = strat_opt.and_then(|s| strategy_tcp_mss(s, &eff_compat));
        let win_clamp = strat_opt.and_then(strategy_tcp_window_clamp);

        let mut s = match connect_tcp_with_fallbacks(TcpFallbackDialOpts {
            dst_sa,
            attempt_timeout,
            protector: &protector,
            tcp_mss: mss,
            tcp_window_clamp: win_clamp,
            is_tg_dc,
            sni_host: effective_host.as_deref(),
            gfe_cache: &gfe_cache,
            ngen,
        })
        .await
        {
            Ok(stream) => stream,
            Err(e) => {
                drop(claim_opt);
                last_failure = Some(e.failure_class());
                break;
            }
        };

        let write_res = match strat_opt {
            Some(strat) => {
                write_tcp_initial_with_strategy(&mut s, &initial, &eff_compat, Some(strat)).await
            }
            None => s.write_all(&initial).await,
        };
        if write_res.is_err() {
            let tcp_rtt_ms = read_socket_rtt_ms(&s);
            drop(claim_opt);
            let fail_ctx = FailureRecordCtx {
                desync_cache: &desync_cache,
                gfe_cache: &gfe_cache,
                ngen,
                dst_ip: dst_sa.ip(),
                host_key: Some(host_key),
                inband_host,
                inband_proto,
                eff_family,
                initial: &initial,
                allow_tls_rec,
                nano_live_enabled: flags.nano_live_enabled,
                bytes_recv: 0,
                syn_rtt_ms: tcp_rtt_ms,
            };
            record_attributed_failure(
                &fail_ctx,
                idx_opt,
                strat_opt,
                ObservedFailureKind::HandshakeRst,
                SystemClock.now_ms(),
            );
            last_failure = Some(FailureClass::Network);
            attempt_num += 1;
            continue;
        }
        if client_done {
            let _ = s.shutdown().await;
        }

        // Hedge on attempt 0 so a broken configured strategy falls over within 500 ms.
        let race_ctx = RaceReplyCtx {
            dst_sa,
            attempt_timeout,
            compat: &compat,
            is_tls_hello,
            is_tg_dc,
            effective_host: effective_host.as_deref(),
            initial: &initial,
            client_done,
            protector: &protector,
            desync_cache: &desync_cache,
            gfe_cache: &gfe_cache,
            from_upstream_tx: &from_upstream_tx,
            ngen,
            allow_hedge: attempt_num == 0,
            attempt_num,
            claim_req: HostClaimReq {
                net_gen: ngen,
                ip: dst_sa.ip(),
                key: Some(host_key),
                category: svc_cat,
                allow_tls_rec,
                preferred_first: None,
            },
        };

        let outcome = race_first_server_reply(
            s,
            RaceAttempt {
                idx_opt,
                strat_opt,
                win_clamp,
                claim: claim_opt,
            },
            &mut tried,
            &race_ctx,
        )
        .await;

        match outcome {
            RaceOutcome::Won(win) => {
                let used_fallback = win.strat_opt != Some(explicit_strat);
                finalize_and_pump_compat_win(
                    win,
                    PumpFinalizeCtx {
                        node_id: node.id,
                        eff_family,
                        dst_ip: dst_sa.ip(),
                        is_tls_hello,
                        is_plain_http,
                        allow_tls_rec,
                        nano_live_enabled: flags.nano_live_enabled,
                        svc_cat,
                        host_key: Some(host_key),
                        effective_host: effective_host.as_deref(),
                        inband_host,
                        inband_proto,
                        initial: &initial,
                        quality,
                        started,
                        pre_up_bytes,
                        used_fallback,
                        explicit_mode_info: Some((
                            flow_cache_key,
                            explicit_strat_name,
                            Some(explicit_strat),
                        )),
                        desync_cache: &desync_cache,
                        gfe_cache: &gfe_cache,
                        to_upstream_rx: &mut to_upstream_rx,
                        from_upstream_tx: &from_upstream_tx,
                        wake: &wake,
                        tel_tx: &tel_tx,
                        sid,
                        ngen,
                        pver,
                    },
                )
                .await;
                return;
            }
            RaceOutcome::ClientCancelled => {
                let _ = tel_tx
                    .send(TelemetryMsg::FlowOutcome {
                        node_id: node.id,
                        session_id: sid,
                        net_gen: ngen,
                        policy_ver: pver,
                        proto: TransportProto::Tcp,
                        family: eff_family,
                        quality,
                        rtt_ms: None,
                        jitter_ms: None,
                        up_bytes: pre_up_bytes,
                        down_bytes: 0,
                        is_one_way: false,
                        failure: Some(FailureClass::ClientCancelled),
                    })
                    .await;
                return;
            }
            RaceOutcome::Failed {
                losers,
                last_failure: fc,
            } => {
                let now_ms = SystemClock.now_ms();
                let fail_ctx = FailureRecordCtx {
                    desync_cache: &desync_cache,
                    gfe_cache: &gfe_cache,
                    ngen,
                    dst_ip: dst_sa.ip(),
                    host_key: Some(host_key),
                    inband_host,
                    inband_proto,
                    eff_family,
                    initial: &initial,
                    allow_tls_rec,
                    nano_live_enabled: flags.nano_live_enabled,
                    bytes_recv: 0,
                    syn_rtt_ms: None,
                };
                for loser in &losers {
                    if loser.kind == ObservedFailureKind::ServerTlsAlert {
                        saw_tls_fatal = true;
                    }
                    record_attributed_failure(
                        &fail_ctx,
                        loser.idx_opt,
                        loser.strat_opt,
                        loser.kind,
                        now_ms,
                    );
                }
                last_failure = Some(fc);
                attempt_num += losers.len().max(1);
            }
        }
    }

    desync_cache.clear_explicit_fallback(ngen, &flow_cache_key);
    let _ = from_upstream_tx.send(Vec::new()).await;
    wake.notify_one();
    emit_service_health_update(
        &tel_tx,
        EmitServiceHealthInput {
            epoch: (ngen, pver),
            service_category: svc_cat,
            strategy_name: Some(explicit_strat_name.clone()),
            failed_explicit_strategy: Some(explicit_strat_name),
            down_bytes: 0,
            midstream_stall: false,
            used_fallback: false,
            failure: last_failure,
        },
    )
    .await;
    let _ = tel_tx
        .send(TelemetryMsg::FlowOutcome {
            node_id: node.id,
            session_id: sid,
            net_gen: ngen,
            policy_ver: pver,
            proto: TransportProto::Tcp,
            family: eff_family,
            quality,
            rtt_ms: None,
            jitter_ms: None,
            up_bytes: pre_up_bytes,
            down_bytes: 0,
            is_one_way: false,
            failure: last_failure,
        })
        .await;
}
