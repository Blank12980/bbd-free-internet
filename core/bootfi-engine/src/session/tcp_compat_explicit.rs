use bootfi_model::{FailureClass, IpFamily, TcpDesyncMode, TransportProto};
use bootfi_policy::{Clock, SystemClock};
use bootfi_transport::{
    resolve_strategy, restore_tcp_window_clamp, strategy_name, strategy_tcp_mss,
    strategy_tcp_window_clamp, write_tcp_initial_with_strategy, DesyncStrategy,
    WIN_CLAMP_RESTORE_BYTES,
};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::health_and_policy::*;
use super::pumps::*;
use super::tcp_compat_flow::*;
use super::tcp_compat_tg_wa::*;
use super::types::*;

pub(super) async fn run_explicit_desync_mode(
    st: CompatPhaseState,
    effective_mode: TcpDesyncMode,
    inband_proto: bootfi_model::IrProtocolContext,
    inband_host: &str,
    _cache_key: Option<&str>,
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
        prefer_direct,
        is_plain_http,
    );
    // Explicit non-Auto LocalCompat mode (or per-SNI override): bounded TLS fallback if explicit mode fails.
    let explicit_strat = resolve_strategy(effective_mode, None);
    let explicit_strat_name = strategy_name(explicit_strat).to_string();
    if !is_tls_hello || !bootfi_transport::standalone_client_hello(&initial) {
        let explicit_mss = strategy_tcp_mss(explicit_strat, &compat);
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
                if write_tcp_initial_with_strategy(&mut s, &initial, &compat, Some(explicit_strat))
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
                let (total_up, total_down, failure, midstream_stall) = pump_tcp_stream_inner(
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
                )
                .await;
                emit_service_health_update(
                    &tel_tx,
                    EmitServiceHealthInput {
                        epoch: (ngen, pver),
                        service_category: svc_cat,
                        strategy_name: Some(explicit_strat_name.clone()),
                        failed_explicit_strategy: if failure.is_some() || midstream_stall {
                            Some(explicit_strat_name)
                        } else {
                            None
                        },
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

    let flow_cache_key = format!(
        "{}|{}|{:?}",
        effective_host.as_deref().unwrap_or_default(),
        dst_sa.ip(),
        effective_mode
    );
    let cached_fb = desync_cache.explicit_fallback(ngen, &flow_cache_key);
    let mut initial_candidates: Vec<Option<DesyncStrategy>> = Vec::with_capacity(6);
    if let Some(fb_opt) = cached_fb {
        initial_candidates.push(fb_opt);
    }
    if !initial_candidates.contains(&Some(explicit_strat)) {
        initial_candidates.push(Some(explicit_strat));
    }

    let mut last_failure = Some(FailureClass::NodeUnavailable);
    let mut tried: Vec<Option<DesyncStrategy>> = Vec::with_capacity(6);
    let mut queue: std::collections::VecDeque<Option<DesyncStrategy>> =
        initial_candidates.into_iter().collect();
    let mut expanded_fallbacks = false;

    while let Some(cand) = queue.pop_front() {
        if !tried.is_empty() {
            if let Some(host) = effective_host.as_deref() {
                let pace_wait = desync_cache.pace_handshake(host, Instant::now());
                if !pace_wait.is_zero() {
                    tokio::time::sleep(pace_wait).await;
                }
            }
        }
        tried.push(cand);
        let mss = cand.and_then(|s| strategy_tcp_mss(s, &compat));
        let win_clamp = cand.and_then(strategy_tcp_window_clamp);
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

        let write_res = match cand {
            Some(strat) => {
                write_tcp_initial_with_strategy(&mut s, &initial, &compat, Some(strat)).await
            }
            None => s.write_all(&initial).await,
        };
        let mut saw_tls_fatal = false;
        if write_res.is_err() {
            let _ = gfe_cache.inband.record_failure(
                inband_host,
                crate::inband_orchestrator::InBandFailureSignal::IncomingRst,
                crate::inband_orchestrator::InBandContext {
                    is_ipv6: eff_family == IpFamily::V6,
                    protocol: inband_proto,
                    ..Default::default()
                },
                SystemClock.now_ms(),
            );
            last_failure = Some(FailureClass::Network);
        } else {
            if client_done {
                let _ = s.shutdown().await;
            }
            let mut first_rx = vec![0u8; 16_384];
            let mut active_cand = cand;
            let mut active_win_clamp = win_clamp;
            let read_outcome = if tried.len() == 1 && !queue.is_empty() && is_tls_hello {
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
                        let allow_hedge = effective_host.as_deref().is_none_or(|h| {
                            desync_cache.pace_handshake(h, Instant::now()).is_zero()
                        });
                        let rem_timeout = Duration::from_millis(900);
                        if allow_hedge {
                            if let Some(cand2) = queue.pop_front() {
                                tried.push(cand2);
                                let mss2 = cand2.and_then(|st| strategy_tcp_mss(st, &compat));
                                let win_clamp2 = cand2.and_then(strategy_tcp_window_clamp);
                                if let Ok(mut s2) =
                                    connect_tcp_with_fallbacks(TcpFallbackDialOpts {
                                        dst_sa,
                                        attempt_timeout: attempt_timeout
                                            .min(Duration::from_millis(900)),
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
                                    let wr2 = match cand2 {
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
                                        let mut rx2 = vec![0u8; 16_384];
                                        let is_good = |r: &std::io::Result<usize>, buf: &[u8]| matches!(r, Ok(n) if *n > 0 && !(*n >= 7 && buf[0] == 0x15 && buf[5] == 0x02));
                                        let race_res = tokio::select! {
                                            _ = from_upstream_tx.closed() => None,
                                            r1 = tokio::time::timeout(rem_timeout, s.read(&mut first_rx)) => Some((true, r1)),
                                            r2 = tokio::time::timeout(rem_timeout, s2.read(&mut rx2)) => Some((false, r2)),
                                        };
                                        match race_res {
                                            None => return,
                                            Some((true, Ok(r1))) if is_good(&r1, &first_rx) => {
                                                Ok(r1)
                                            }
                                            Some((false, Ok(r2))) if is_good(&r2, &rx2) => {
                                                s = s2;
                                                first_rx = rx2;
                                                active_cand = cand2;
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
                                                    Ok(r2) if is_good(&r2, &rx2) => {
                                                        s = s2;
                                                        first_rx = rx2;
                                                        active_cand = cand2;
                                                        active_win_clamp = win_clamp2;
                                                        Ok(r2)
                                                    }
                                                    other => other,
                                                }
                                            }
                                            Some((false, _)) => {
                                                tokio::time::timeout(
                                                    rem_timeout,
                                                    s.read(&mut first_rx),
                                                )
                                                .await
                                            }
                                        }
                                    } else {
                                        tokio::time::timeout(rem_timeout, s.read(&mut first_rx))
                                            .await
                                    }
                                } else {
                                    tokio::time::timeout(rem_timeout, s.read(&mut first_rx)).await
                                }
                            } else {
                                tokio::time::timeout(rem_timeout, s.read(&mut first_rx)).await
                            }
                        } else {
                            tokio::time::timeout(rem_timeout, s.read(&mut first_rx)).await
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
                    res = tokio::time::timeout(Duration::from_millis(1400), s.read(&mut first_rx)) => res,
                }
            };
            let cand = active_cand;
            let win_clamp = active_win_clamp;
            match read_outcome {
                Ok(Ok(n)) if n > 0 => {
                    let is_tls_fatal = n >= 7 && first_rx[0] == 0x15 && first_rx[5] == 0x02;
                    if !is_tls_fatal {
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
                        if tried.len() > 1 || cached_fb.is_some() {
                            desync_cache.record_explicit_fallback(ngen, &flow_cache_key, cand);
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
                        let (total_up, total_down, failure, midstream_stall) =
                            pump_tcp_stream_inner(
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
                                    is_video_quality: quality
                                        == bootfi_model::QualityProfile::Video,
                                },
                            )
                            .await;
                        if (midstream_stall || failure.is_some())
                            && (cached_fb.is_some() || cand != Some(explicit_strat))
                        {
                            desync_cache.clear_explicit_fallback(ngen, &flow_cache_key);
                        }
                        let inband_now_ms = SystemClock.now_ms();
                        if !midstream_stall && failure.is_none() && total_down > n as u64 {
                            gfe_cache.inband.record_success_for(
                                inband_host,
                                inband_proto,
                                inband_now_ms,
                            );
                        } else if midstream_stall
                            || matches!(
                                failure,
                                Some(FailureClass::BlackholeZeroDownstream | FailureClass::Network)
                            )
                        {
                            let sig = if midstream_stall {
                                crate::inband_orchestrator::InBandFailureSignal::TcpStall16k
                            } else if matches!(failure, Some(FailureClass::BlackholeZeroDownstream))
                            {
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
                        }
                        let used_fallback = cand != Some(explicit_strat);
                        let cand_name = cand.map(|s| strategy_name(s).to_string());
                        let failed_explicit =
                            if used_fallback || failure.is_some() || midstream_stall {
                                Some(explicit_strat_name.clone())
                            } else {
                                None
                            };
                        emit_service_health_update(
                            &tel_tx,
                            EmitServiceHealthInput {
                                epoch: (ngen, pver),
                                service_category: svc_cat,
                                strategy_name: cand_name,
                                failed_explicit_strategy: failed_explicit,
                                down_bytes: total_down,
                                midstream_stall,
                                used_fallback,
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
                    saw_tls_fatal = true;
                    let _ = gfe_cache.inband.record_failure(
                        inband_host,
                        crate::inband_orchestrator::InBandFailureSignal::IncomingRst,
                        crate::inband_orchestrator::InBandContext {
                            is_ipv6: eff_family == IpFamily::V6,
                            protocol: inband_proto,
                            ..Default::default()
                        },
                        SystemClock.now_ms(),
                    );
                    last_failure = Some(FailureClass::Network);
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
                    last_failure = Some(FailureClass::BlackholeZeroDownstream);
                }
            }
        }

        if !expanded_fallbacks {
            expanded_fallbacks = true;
            if let Some(active) = gfe_cache.inband.active_strategy_for(
                inband_host,
                inband_proto,
                SystemClock.now_ms(),
            ) {
                if let Some(strat) =
                    bootfi_transport::parse_desync_strategy_name(&active.legacy_name)
                {
                    if compat.tls_record_split
                        || !bootfi_transport::strategy_uses_tls_record_split(strat)
                    {
                        let cand_opt = Some(strat);
                        if !tried.contains(&cand_opt) && !queue.contains(&cand_opt) {
                            queue.push_back(cand_opt);
                        }
                    }
                }
            }
            let extras: [Option<DesyncStrategy>; 10] = if saw_tls_fatal {
                [
                    None,
                    Some(DesyncStrategy::Split1DisorderSni),
                    Some(DesyncStrategy::Disorder1TlsRecSni),
                    Some(DesyncStrategy::RawMultiSplitSni),
                    Some(DesyncStrategy::MssSplitSni),
                    Some(DesyncStrategy::MultiSplitSniTlsRec),
                    Some(DesyncStrategy::RawSplitSni),
                    Some(DesyncStrategy::Split1OobSni),
                    Some(DesyncStrategy::RawOobSni),
                    Some(DesyncStrategy::WinClampMssDisorder),
                ]
            } else {
                [
                    Some(DesyncStrategy::Split1DisorderSni),
                    Some(DesyncStrategy::Disorder1TlsRecSni),
                    Some(DesyncStrategy::RawMultiSplitSni),
                    Some(DesyncStrategy::MssSplitSni),
                    Some(DesyncStrategy::MultiSplitSniTlsRec),
                    Some(DesyncStrategy::RawSplitSni),
                    Some(DesyncStrategy::Split1OobSni),
                    Some(DesyncStrategy::RawOobSni),
                    Some(DesyncStrategy::WinClampMssDisorder),
                    None,
                ]
            };
            for extra in extras {
                if extra.is_some_and(|s| {
                    !compat.tls_record_split && bootfi_transport::strategy_uses_tls_record_split(s)
                }) {
                    continue;
                }
                if !tried.contains(&extra) && !queue.contains(&extra) {
                    queue.push_back(extra);
                }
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
            used_fallback: tried.iter().any(|c| *c != Some(explicit_strat)),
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
