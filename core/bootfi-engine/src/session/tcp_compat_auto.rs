use bootfi_model::{FailureClass, IpFamily, TcpDesyncMode, TransportProto};
use bootfi_policy::{Clock, SystemClock};
use bootfi_transport::{
    restore_tcp_window_clamp, strategy_name, strategy_tcp_mss, strategy_tcp_window_clamp,
    write_tcp_initial_with_strategy, AUTO_CHAIN, WIN_CLAMP_RESTORE_BYTES,
};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::health_and_policy::*;
use super::pumps::*;
use super::tcp_compat_flow::*;
use super::tcp_compat_tg_wa::*;
use super::types::*;

pub(super) async fn run_auto_desync_mode(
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
        is_tg_dc,
        sni_group,
        &tg_ws_cache,
        effective_mode,
        inband_proto,
        inband_host,
        prefer_direct,
        is_plain_http,
    );
    if prefer_direct || effective_mode == TcpDesyncMode::Auto {
        let allow_tls_rec = compat.tls_record_split && is_tls_hello;
        let start_idx = desync_cache.preferred_for_flow_hierarchical(
            ngen,
            dst_sa.ip(),
            cache_key,
            svc_cat,
            allow_tls_rec,
        );
        let mut attempt_plan = build_auto_attempt_plan(start_idx, is_tls_hello, allow_tls_rec);
        if !allow_tls_rec {
            attempt_plan
                .retain(|(_, s)| !s.is_some_and(bootfi_transport::strategy_uses_tls_record_split));
        }
        let mut pinned_reserve = false;
        if let Some(reserve) = desync_cache.reserve_for_flow(ngen, dst_sa.ip(), cache_key) {
            if attempt_plan.len() > 2
                && Some(reserve) != attempt_plan[0].0
                && is_tls_hello
                && (allow_tls_rec
                    || !bootfi_transport::strategy_uses_tls_record_split(AUTO_CHAIN[reserve]))
            {
                attempt_plan.retain(|(idx, _)| *idx != Some(reserve));
                attempt_plan.insert(1, (Some(reserve), Some(AUTO_CHAIN[reserve])));
                pinned_reserve = true;
                if attempt_plan.len() > 9 {
                    attempt_plan.remove(8);
                }
            }
        }
        let sort_start = if pinned_reserve { 2 } else { 1 };
        if attempt_plan.len() > sort_start + 1 {
            let tail = &mut attempt_plan[sort_start..];
            tail.sort_by(|a, b| {
                let fa =
                    a.1.map(|s| desync_cache.family_failure_score(ngen, s))
                        .unwrap_or(u32::MAX);
                let fb =
                    b.1.map(|s| desync_cache.family_failure_score(ngen, s))
                        .unwrap_or(u32::MAX);
                fa.cmp(&fb).then_with(|| {
                    let ua =
                        a.1.map(|s| desync_cache.ucb1_family_score(ngen, s))
                            .unwrap_or(f64::NEG_INFINITY);
                    let ub =
                        b.1.map(|s| desync_cache.ucb1_family_score(ngen, s))
                            .unwrap_or(f64::NEG_INFINITY);
                    ub.total_cmp(&ua)
                })
            });
        }
        if prefer_direct {
            attempt_plan.retain(|(_, strategy)| strategy.is_some());
            attempt_plan.insert(0, (None, None));
        }
        promote_inband_strategy(
            &mut attempt_plan,
            &gfe_cache.inband,
            inband_host,
            inband_proto,
            SystemClock.now_ms(),
            prefer_direct,
            allow_tls_rec,
        );
        // Never repeat an application write or TLS early data on a second connection.
        if !bootfi_transport::standalone_client_hello(&initial) {
            attempt_plan.truncate(1);
        }
        let total_planned = attempt_plan.len();
        let mut last_failure = Some(FailureClass::NodeUnavailable);
        let mut attempt_idx = 0usize;

        while attempt_idx < attempt_plan.len() {
            let attempt = attempt_idx;
            let (strat_idx_opt, strat_opt) = attempt_plan[attempt];
            attempt_idx += 1;
            if attempt >= 1 {
                if let Some(host) = effective_host.as_deref() {
                    let pace_wait = desync_cache.pace_handshake(host, Instant::now());
                    if !pace_wait.is_zero() {
                        tokio::time::sleep(pace_wait).await;
                    }
                }
            }
            let mss = strat_opt.and_then(|s| strategy_tcp_mss(s, &compat));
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
                    last_failure = Some(e.failure_class());
                    break;
                }
            };

            let write_res = match strat_opt {
                Some(strat) => {
                    write_tcp_initial_with_strategy(&mut s, &initial, &compat, Some(strat)).await
                }
                None => s.write_all(&initial).await,
            };
            if let Err(io_err) = write_res {
                let (signal, fclass) = match io_err.kind() {
                    std::io::ErrorKind::TimedOut => (
                        crate::inband_orchestrator::InBandFailureSignal::HandshakeTimeout,
                        FailureClass::Network,
                    ),
                    std::io::ErrorKind::PermissionDenied => (
                        crate::inband_orchestrator::InBandFailureSignal::IncomingRst,
                        FailureClass::PolicyDenied,
                    ),
                    std::io::ErrorKind::UnexpectedEof => (
                        crate::inband_orchestrator::InBandFailureSignal::HandshakeEof,
                        FailureClass::Network,
                    ),
                    _ => (
                        crate::inband_orchestrator::InBandFailureSignal::IncomingRst,
                        FailureClass::Network,
                    ),
                };
                let _ = gfe_cache.inband.record_failure(
                    inband_host,
                    signal,
                    crate::inband_orchestrator::InBandContext {
                        is_ipv6: eff_family == IpFamily::V6,
                        protocol: inband_proto,
                        ..Default::default()
                    },
                    SystemClock.now_ms(),
                );
                if let Some(strat_idx) = strat_idx_opt {
                    desync_cache.advance_for_flow_filtered(
                        ngen,
                        dst_sa.ip(),
                        cache_key,
                        strat_idx,
                        allow_tls_rec,
                    );
                }
                if let Some(strat) = strat_opt {
                    desync_cache.record_family_failure(ngen, strat);
                }
                last_failure = Some(fclass);
                continue;
            }
            if client_done {
                let _ = s.shutdown().await;
            }

            if total_planned == 1 {
                let pending_clamp = win_clamp.map(|_| WIN_CLAMP_RESTORE_BYTES as u64);
                let rtt = started.elapsed().as_millis() as u32;
                let mut first_down_sample = Vec::new();
                let (total_up, total_down, failure, midstream_stall) =
                    pump_tcp_stream_inner_sampled(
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
                        is_plain_http.then_some(&mut first_down_sample),
                    )
                    .await;
                let http_dpi_redir = is_plain_http
                    && crate::inband_orchestrator::is_dpi_http_redirect(
                        &first_down_sample,
                        effective_host.as_deref(),
                    );
                let inband_now_ms = SystemClock.now_ms();
                if http_dpi_redir {
                    let _ = gfe_cache.inband.record_failure(
                        inband_host,
                        crate::inband_orchestrator::InBandFailureSignal::HttpDpiRedirect,
                        crate::inband_orchestrator::InBandContext {
                            is_ipv6: eff_family == IpFamily::V6,
                            protocol: inband_proto,
                            bytes_recv: total_down,
                            ..Default::default()
                        },
                        inband_now_ms,
                    );
                    if let Some(strat_idx) = strat_idx_opt {
                        desync_cache.advance_for_flow_filtered(
                            ngen,
                            dst_sa.ip(),
                            cache_key,
                            strat_idx,
                            allow_tls_rec,
                        );
                    }
                    if let Some(strat) = strat_opt {
                        desync_cache.record_family_failure(ngen, strat);
                    }
                } else if !midstream_stall && failure.is_none() && total_down > 0 {
                    if let Some(idx) = strat_idx_opt {
                        desync_cache.record_success_with_category(
                            ngen,
                            dst_sa.ip(),
                            cache_key,
                            svc_cat,
                            idx,
                        );
                    }
                    if let Some(strat) = strat_opt {
                        desync_cache.record_family_success(ngen, strat);
                    }
                    gfe_cache
                        .inband
                        .record_success_for(inband_host, inband_proto, inband_now_ms);
                } else if midstream_stall
                    || matches!(
                        failure,
                        Some(FailureClass::BlackholeZeroDownstream | FailureClass::Network)
                    )
                {
                    let sig = if midstream_stall {
                        crate::inband_orchestrator::InBandFailureSignal::TcpStall16k
                    } else if matches!(failure, Some(FailureClass::BlackholeZeroDownstream)) {
                        crate::inband_orchestrator::InBandFailureSignal::HandshakeTimeout
                    } else {
                        crate::inband_orchestrator::InBandFailureSignal::HandshakeEof
                    };
                    let _ = gfe_cache.inband.record_failure(
                        inband_host,
                        sig,
                        crate::inband_orchestrator::InBandContext {
                            is_ipv6: eff_family == IpFamily::V6,
                            protocol: inband_proto,
                            bytes_recv: total_down,
                            ..Default::default()
                        },
                        inband_now_ms,
                    );
                    if midstream_stall
                        || matches!(failure, Some(FailureClass::BlackholeZeroDownstream))
                    {
                        if let Some(strat_idx) = strat_idx_opt {
                            desync_cache.advance_for_flow_filtered(
                                ngen,
                                dst_sa.ip(),
                                cache_key,
                                strat_idx,
                                allow_tls_rec,
                            );
                        }
                        if let Some(strat) = strat_opt {
                            desync_cache.record_family_failure(ngen, strat);
                        }
                    }
                }
                emit_service_health_update(
                    &tel_tx,
                    EmitServiceHealthInput {
                        epoch: (ngen, pver),
                        service_category: svc_cat,
                        strategy_name: strat_opt.map(|st| strategy_name(st).to_string()),
                        failed_explicit_strategy: None,
                        down_bytes: total_down,
                        midstream_stall,
                        used_fallback: false,
                        failure,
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
                        rtt_ms: Some(rtt),
                        jitter_ms: None,
                        up_bytes: total_up,
                        down_bytes: total_down,
                        is_one_way: false,
                        failure,
                    })
                    .await;
                return;
            }

            let mut first_rx = vec![0u8; 16_384];
            let server_hello_timeout = if attempt >= 4 {
                Duration::from_millis(1000)
            } else {
                Duration::from_millis(1400)
            };
            let mut active_strat_idx = strat_idx_opt;
            let mut active_strat = strat_opt;
            let mut active_win_clamp = win_clamp;
            let read_outcome = if attempt == 0 && attempt_idx < attempt_plan.len() && is_tls_hello {
                let hedge_wait = Duration::from_millis(500);
                let first_phase = tokio::select! {
                    _ = from_upstream_tx.closed() => {
                        let _ = tel_tx.send(TelemetryMsg::FlowOutcome {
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
                        }).await;
                        return;
                    }
                    res = tokio::time::timeout(hedge_wait, s.read(&mut first_rx)) => res,
                };
                match first_phase {
                    Ok(inner) => Ok(inner),
                    Err(_) => {
                        // Primary did not reply within 500ms; launch a hedged 2nd candidate if pacer permits.
                        let allow_hedge = effective_host.as_deref().is_none_or(|h| {
                            desync_cache.pace_handshake(h, Instant::now()).is_zero()
                        });
                        if allow_hedge {
                            let (idx2_opt, strat2_opt) = attempt_plan[attempt_idx];
                            let mss2 = strat2_opt.and_then(|st| strategy_tcp_mss(st, &compat));
                            let win_clamp2 = strat2_opt.and_then(strategy_tcp_window_clamp);
                            let rem_timeout = server_hello_timeout.saturating_sub(hedge_wait);
                            if let Ok(mut s2) = connect_tcp_with_fallbacks(TcpFallbackDialOpts {
                                dst_sa,
                                attempt_timeout: attempt_timeout.min(Duration::from_millis(900)),
                                protector: &protector,
                                tcp_mss: mss2,
                                tcp_window_clamp: win_clamp2,
                                is_tg_dc,
                                sni_host: effective_host.as_deref(),
                                gfe_cache: &gfe_cache,
                                ngen,
                            })
                            .await
                            {
                                let wr2 = match strat2_opt {
                                    Some(st) => {
                                        write_tcp_initial_with_strategy(
                                            &mut s2,
                                            &initial,
                                            &compat,
                                            Some(st),
                                        )
                                        .await
                                    }
                                    None => s2.write_all(&initial).await,
                                };
                                if wr2.is_ok() {
                                    if client_done {
                                        let _ = s2.shutdown().await;
                                    }
                                    attempt_idx += 1;
                                    let mut rx2 = vec![0u8; 16_384];
                                    let is_good_reply = |r: &std::io::Result<usize>, buf: &[u8]| matches!(r, Ok(n) if *n > 0 && !(*n >= 7 && buf[0] == 0x15 && buf[5] == 0x02));
                                    let race_res = tokio::select! {
                                        _ = from_upstream_tx.closed() => None,
                                        r1 = tokio::time::timeout(rem_timeout, s.read(&mut first_rx)) => Some((true, r1)),
                                        r2 = tokio::time::timeout(rem_timeout, s2.read(&mut rx2)) => Some((false, r2)),
                                    };
                                    match race_res {
                                        None => return,
                                        Some((true, Ok(r1))) if is_good_reply(&r1, &first_rx) => {
                                            Ok(r1)
                                        }
                                        Some((false, Ok(r2))) if is_good_reply(&r2, &rx2) => {
                                            s = s2;
                                            first_rx = rx2;
                                            active_strat_idx = idx2_opt;
                                            active_strat = strat2_opt;
                                            active_win_clamp = win_clamp2;
                                            Ok(r2)
                                        }
                                        Some((true, _)) => {
                                            match tokio::time::timeout(
                                                rem_timeout,
                                                s2.read(&mut rx2),
                                            )
                                            .await
                                            {
                                                Ok(r2) if is_good_reply(&r2, &rx2) => {
                                                    s = s2;
                                                    first_rx = rx2;
                                                    active_strat_idx = idx2_opt;
                                                    active_strat = strat2_opt;
                                                    active_win_clamp = win_clamp2;
                                                    Ok(r2)
                                                }
                                                other => other,
                                            }
                                        }
                                        Some((false, _)) => {
                                            tokio::time::timeout(rem_timeout, s.read(&mut first_rx))
                                                .await
                                        }
                                    }
                                } else {
                                    tokio::time::timeout(rem_timeout, s.read(&mut first_rx)).await
                                }
                            } else {
                                tokio::time::timeout(rem_timeout, s.read(&mut first_rx)).await
                            }
                        } else {
                            tokio::time::timeout(
                                server_hello_timeout.saturating_sub(hedge_wait),
                                s.read(&mut first_rx),
                            )
                            .await
                        }
                    }
                }
            } else {
                tokio::select! {
                    _ = from_upstream_tx.closed() => {
                        let _ = tel_tx.send(TelemetryMsg::FlowOutcome {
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
                        }).await;
                        return;
                    }
                    res = tokio::time::timeout(server_hello_timeout, s.read(&mut first_rx)) => res,
                }
            };
            let strat_idx_opt = active_strat_idx;
            let strat_opt = active_strat;
            let win_clamp = active_win_clamp;

            match read_outcome {
                Ok(Ok(n)) if n > 0 => {
                    let pending_clamp = if win_clamp.is_some() {
                        if n >= WIN_CLAMP_RESTORE_BYTES {
                            restore_tcp_window_clamp(&s);
                            None
                        } else {
                            Some(WIN_CLAMP_RESTORE_BYTES as u64)
                        }
                    } else {
                        None
                    };
                    let is_tls_fatal = n >= 7 && first_rx[0] == 0x15 && first_rx[5] == 0x02;
                    let is_http_dpi_redir = !is_tls_hello
                        && crate::inband_orchestrator::is_dpi_http_redirect(
                            &first_rx[..n],
                            effective_host.as_deref(),
                        );
                    let inband_now_ms = SystemClock.now_ms();
                    if (is_tls_fatal || is_http_dpi_redir) && attempt + 1 < total_planned {
                        let sig = if is_http_dpi_redir {
                            crate::inband_orchestrator::InBandFailureSignal::HttpDpiRedirect
                        } else {
                            crate::inband_orchestrator::InBandFailureSignal::IncomingRst
                        };
                        let _ = gfe_cache.inband.record_failure(
                            inband_host,
                            sig,
                            crate::inband_orchestrator::InBandContext {
                                is_ipv6: eff_family == IpFamily::V6,
                                protocol: inband_proto,
                                ..Default::default()
                            },
                            inband_now_ms,
                        );
                        if let Some(strat_idx) = strat_idx_opt {
                            desync_cache.advance_for_flow_filtered(
                                ngen,
                                dst_sa.ip(),
                                cache_key,
                                strat_idx,
                                allow_tls_rec,
                            );
                        }
                        if let Some(strat) = strat_opt {
                            desync_cache.record_family_failure(ngen, strat);
                        }
                        last_failure = Some(FailureClass::Network);
                        continue;
                    }
                    let send_err = from_upstream_tx.send(first_rx[..n].to_vec()).await.is_err();
                    wake.notify_one();
                    if send_err {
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
                                down_bytes: n as u64,
                                is_one_way: false,
                                failure: Some(FailureClass::ClientCancelled),
                            })
                            .await;
                        return;
                    }

                    let rtt = started.elapsed().as_millis() as u32;
                    let (total_up, total_down, failure, midstream_stall) = pump_tcp_stream_inner(
                        &mut s,
                        &mut to_upstream_rx,
                        &from_upstream_tx,
                        &wake,
                        TcpPumpOpts {
                            compat: None,
                            first_write: false,
                            initial_up: pre_up_bytes,
                            initial_down: n as u64,
                            restore_clamp_at_bytes: pending_clamp,
                            enable_16k_stall_watchdog: is_tls_hello,
                            idle_timeout: if is_tls_hello {
                                TCP_READ_IDLE_TIMEOUT
                            } else {
                                TCP_CHAT_IDLE_TIMEOUT
                            },
                            is_video_quality: quality == bootfi_model::QualityProfile::Video,
                        },
                    )
                    .await;
                    if !is_tls_fatal
                        && !midstream_stall
                        && failure.is_none()
                        && total_down > n as u64
                    {
                        if let Some(idx) = strat_idx_opt {
                            desync_cache.record_success_with_category(
                                ngen,
                                dst_sa.ip(),
                                cache_key,
                                svc_cat,
                                idx,
                            );
                        }
                        if let Some(strat) = strat_opt {
                            desync_cache.record_family_success(ngen, strat);
                        }
                        gfe_cache.inband.record_success_for(
                            inband_host,
                            inband_proto,
                            inband_now_ms,
                        );
                    }
                    if midstream_stall
                        || matches!(failure, Some(FailureClass::BlackholeZeroDownstream))
                    {
                        let sig = if midstream_stall {
                            crate::inband_orchestrator::InBandFailureSignal::TcpStall16k
                        } else {
                            crate::inband_orchestrator::InBandFailureSignal::HandshakeEof
                        };
                        let _ = gfe_cache.inband.record_failure(
                            inband_host,
                            sig,
                            crate::inband_orchestrator::InBandContext {
                                is_ipv6: eff_family == IpFamily::V6,
                                protocol: inband_proto,
                                bytes_recv: total_down,
                                ..Default::default()
                            },
                            inband_now_ms,
                        );
                        if let Some(strat_idx) = strat_idx_opt {
                            desync_cache.advance_for_flow_filtered(
                                ngen,
                                dst_sa.ip(),
                                cache_key,
                                strat_idx,
                                allow_tls_rec,
                            );
                        }
                        if let Some(strat) = strat_opt {
                            desync_cache.record_family_failure(ngen, strat);
                        }
                    }
                    emit_service_health_update(
                        &tel_tx,
                        EmitServiceHealthInput {
                            epoch: (ngen, pver),
                            service_category: svc_cat,
                            strategy_name: strat_opt.map(|st| strategy_name(st).to_string()),
                            failed_explicit_strategy: None,
                            down_bytes: total_down,
                            midstream_stall,
                            used_fallback: prefer_direct && attempt > 0,
                            failure,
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
                            rtt_ms: Some(rtt),
                            jitter_ms: None,
                            up_bytes: total_up,
                            down_bytes: total_down,
                            is_one_way: false,
                            failure,
                        })
                        .await;
                    return;
                }
                Ok(Ok(_)) => {
                    let _ = gfe_cache.inband.record_failure(
                        inband_host,
                        crate::inband_orchestrator::InBandFailureSignal::HandshakeEof,
                        crate::inband_orchestrator::InBandContext {
                            is_ipv6: eff_family == IpFamily::V6,
                            protocol: inband_proto,
                            ..Default::default()
                        },
                        SystemClock.now_ms(),
                    );
                    if let Some(strat_idx) = strat_idx_opt {
                        desync_cache.advance_for_flow_filtered(
                            ngen,
                            dst_sa.ip(),
                            cache_key,
                            strat_idx,
                            allow_tls_rec,
                        );
                    }
                    if let Some(strat) = strat_opt {
                        desync_cache.record_family_failure(ngen, strat);
                    }
                    last_failure = Some(FailureClass::Network);
                }
                Ok(Err(e)) => {
                    let sig = if e.kind() == std::io::ErrorKind::ConnectionReset {
                        crate::inband_orchestrator::InBandFailureSignal::IncomingRst
                    } else {
                        crate::inband_orchestrator::InBandFailureSignal::HandshakeEof
                    };
                    let _ = gfe_cache.inband.record_failure(
                        inband_host,
                        sig,
                        crate::inband_orchestrator::InBandContext {
                            is_ipv6: eff_family == IpFamily::V6,
                            protocol: inband_proto,
                            ..Default::default()
                        },
                        SystemClock.now_ms(),
                    );
                    if let Some(strat_idx) = strat_idx_opt {
                        desync_cache.advance_for_flow_filtered(
                            ngen,
                            dst_sa.ip(),
                            cache_key,
                            strat_idx,
                            allow_tls_rec,
                        );
                    }
                    if let Some(strat) = strat_opt {
                        desync_cache.record_family_failure(ngen, strat);
                    }
                    last_failure = Some(FailureClass::Network);
                }
                Err(_) => {
                    let _ = gfe_cache.inband.record_failure(
                        inband_host,
                        crate::inband_orchestrator::InBandFailureSignal::HandshakeTimeout,
                        crate::inband_orchestrator::InBandContext {
                            is_ipv6: eff_family == IpFamily::V6,
                            protocol: inband_proto,
                            ..Default::default()
                        },
                        SystemClock.now_ms(),
                    );
                    if let Some(strat_idx) = strat_idx_opt {
                        desync_cache.advance_for_flow_filtered(
                            ngen,
                            dst_sa.ip(),
                            cache_key,
                            strat_idx,
                            allow_tls_rec,
                        );
                    }
                    if let Some(strat) = strat_opt {
                        desync_cache.record_family_failure(ngen, strat);
                    }
                    last_failure = Some(FailureClass::BlackholeZeroDownstream);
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
}
