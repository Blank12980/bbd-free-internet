//! Live `TcpDesyncMode::Auto` (and `prefer_direct`) connection handler using shared per-host
//! strategy coordination (`wait_and_claim_next`), 10-handshakes/10s budget, hedged first-reply
//! racing (`tcp_compat_race`), and Stage 1.1 three-outcome freeze attribution.

use bootfi_model::{FailureClass, TcpDesyncMode, TransportProto};
use bootfi_policy::{Clock, SystemClock};
use bootfi_transport::{
    strategy_tcp_mss, strategy_tcp_window_clamp, write_tcp_initial_with_strategy, DesyncStrategy,
    HostClaimReq, ObservedFailureKind, AUTO_CHAIN, WIN_CLAMP_RESTORE_BYTES,
};
use tokio::io::AsyncWriteExt;

use super::health_and_policy::*;
use super::pumps::*;
use super::tcp_compat_flow::*;
use super::tcp_compat_race::*;
use super::tcp_compat_tg_wa::*;
use super::types::*;

/// Maximum strategy attempts a single flow may issue (further bounded by the host 10/10s budget).
const MAX_AUTO_ATTEMPTS_PER_FLOW: usize = 10;

pub(super) async fn run_auto_desync_mode(
    st: CompatPhaseState,
    _effective_mode: TcpDesyncMode,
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
    let _ = (app_pkg, domain_rule_id, sni_group, &tg_ws_cache);

    let flags = compat.effective_search_flags();
    let allow_tls_rec = compat.tls_record_split && is_tls_hello;
    let is_v6 = dst_sa.ip().is_ipv6();
    let host_key_buf = dst_sa.ip().to_string();
    let host_key = effective_host
        .as_deref()
        .or(cache_key)
        .unwrap_or(host_key_buf.as_str());
    let standalone_ch = bootfi_transport::standalone_client_hello(&initial);

    // Stage 3.4: BootFI-Nano is disabled in live traffic by default (`nano_live_enabled == false`).
    let nano_preferred = if flags.nano_live_enabled && !prefer_direct {
        gfe_cache
            .inband
            .active_strategy_for(inband_host, inband_proto, SystemClock.now_ms())
            .and_then(|active| bootfi_transport::parse_desync_strategy_name(&active.legacy_name))
            .filter(|&s| allow_tls_rec || !bootfi_transport::strategy_uses_tls_record_split(s))
    } else {
        None
    };

    let claim_req = HostClaimReq {
        net_gen: ngen,
        ip: dst_sa.ip(),
        key: Some(host_key),
        category: svc_cat,
        allow_tls_rec,
        preferred_first: nano_preferred,
    };

    // Never replay non-idempotent writes (or TLS early data) across multiple TCP connections.
    if !standalone_ch {
        let mut tried = Vec::new();
        let (idx_opt, strat_opt, claim_opt) = if prefer_direct {
            (None, None, None)
        } else if let Some(guard) = desync_cache.wait_and_claim_next(&claim_req, &tried).await {
            let idx = guard.index();
            let strat = guard.strategy();
            tried.push(strat);
            (Some(idx), Some(strat), Some(guard))
        } else {
            (None, None, None)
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
                let _ = from_upstream_tx.send(Vec::new()).await;
                wake.notify_one();
                let fc = e.failure_class();
                emit_service_health_update(
                    &tel_tx,
                    EmitServiceHealthInput {
                        epoch: (ngen, pver),
                        service_category: svc_cat,
                        strategy_name: strat_opt
                            .map(|st| bootfi_transport::strategy_name(st).to_string()),
                        failed_explicit_strategy: None,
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
                return;
            }
        };
        let tcp_rtt_ms = read_socket_rtt_ms(&s);
        let write_res = match strat_opt {
            Some(strat) => {
                write_tcp_initial_with_strategy(&mut s, &initial, &eff_compat, Some(strat)).await
            }
            None => s.write_all(&initial).await,
        };
        if let Err(io_err) = write_res {
            drop(claim_opt);
            let kind = match io_err.kind() {
                std::io::ErrorKind::TimedOut => ObservedFailureKind::SilentDrop,
                _ => ObservedFailureKind::HandshakeRst,
            };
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
            record_attributed_failure(&fail_ctx, idx_opt, strat_opt, kind, SystemClock.now_ms());
            let _ = from_upstream_tx.send(Vec::new()).await;
            wake.notify_one();
            let fc = if io_err.kind() == std::io::ErrorKind::PermissionDenied {
                FailureClass::PolicyDenied
            } else {
                FailureClass::Network
            };
            emit_service_health_update(
                &tel_tx,
                EmitServiceHealthInput {
                    epoch: (ngen, pver),
                    service_category: svc_cat,
                    strategy_name: strat_opt
                        .map(|st| bootfi_transport::strategy_name(st).to_string()),
                    failed_explicit_strategy: None,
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
            return;
        }
        if client_done {
            let _ = s.shutdown().await;
        }
        if let Some(claim) = claim_opt {
            claim.release();
        }
        let pending_clamp = win_clamp.map(|_| WIN_CLAMP_RESTORE_BYTES as u64);
        let rtt = started.elapsed().as_millis() as u32;
        let mut first_down_sample = Vec::new();
        let report = pump_tcp_stream_detailed(
            &mut s,
            &mut to_upstream_rx,
            &from_upstream_tx,
            &wake,
            TcpPumpOpts {
                compat: None,
                first_write: false,
                initial_up: pre_up_bytes,
                initial_down: 0,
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
                down_prefix: &[],
                is_tls: is_tls_hello,
                tcp_rtt_ms,
                traffic_monitor: Some(&gfe_cache.traffic_monitor),
                first_down_sample: is_plain_http.then_some(&mut first_down_sample),
                stall_timeout_override: None,
            },
        )
        .await;
        apply_post_pump_outcomes(
            report,
            &first_down_sample,
            idx_opt,
            strat_opt,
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
                explicit_mode_info: None,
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

    // Standalone TLS ClientHello: shared per-host search loop using `wait_and_claim_next`.
    let mut tried: Vec<DesyncStrategy> = Vec::with_capacity(MAX_AUTO_ATTEMPTS_PER_FLOW);
    let mut tried_direct = false;
    let mut last_failure = Some(FailureClass::NodeUnavailable);
    let mut attempt_num = 0usize;
    let max_attempts = MAX_AUTO_ATTEMPTS_PER_FLOW.min(AUTO_CHAIN.len());

    while attempt_num < max_attempts {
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

        let (idx_opt, strat_opt, claim_opt) = if prefer_direct && !tried_direct {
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
        } else if !tried_direct && is_tls_hello {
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
        if let Err(io_err) = write_res {
            let tcp_rtt_ms = read_socket_rtt_ms(&s);
            drop(claim_opt);
            let (kind, fc) = match io_err.kind() {
                std::io::ErrorKind::TimedOut => {
                    (ObservedFailureKind::SilentDrop, FailureClass::Network)
                }
                std::io::ErrorKind::PermissionDenied => (
                    ObservedFailureKind::HandshakeRst,
                    FailureClass::PolicyDenied,
                ),
                _ => (ObservedFailureKind::HandshakeRst, FailureClass::Network),
            };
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
            record_attributed_failure(&fail_ctx, idx_opt, strat_opt, kind, SystemClock.now_ms());
            last_failure = Some(fc);
            attempt_num += 1;
            continue;
        }
        if client_done {
            let _ = s.shutdown().await;
        }

        // Hedge on attempt 0 when no winner is known yet (or when direct is being raced).
        let allow_hedge = attempt_num == 0 && !(prefer_direct && strat_opt.is_none());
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
            allow_hedge,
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
                let used_fallback = prefer_direct && win.strat_opt.is_some();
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
                        explicit_mode_info: None,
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

    let _ = from_upstream_tx.send(Vec::new()).await;
    wake.notify_one();
    emit_service_health_update(
        &tel_tx,
        EmitServiceHealthInput {
            epoch: (ngen, pver),
            service_category: svc_cat,
            strategy_name: None,
            failed_explicit_strategy: None,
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
