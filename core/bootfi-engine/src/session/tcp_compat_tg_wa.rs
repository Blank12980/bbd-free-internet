use bootfi_model::{
    FailureClass, IpFamily, LocalCompatProfile, NetworkGeneration, NodeConfig, PolicyVersion,
    QualityProfile, SessionId, TransportProto,
};
use bootfi_transport::{
    classify_sni_category, connect_tcp_protected_with_opts, extract_tls_sni_host,
    global_cf_proxy_pool, is_connectivity_204_http_request, is_os_connectivity_check_host,
    is_telegram_dc_ip, parse_and_patch_mtproto_init, resolve_strategy, strategy_name,
    tls_client_hello_expected_len, whatsapp_noise_handshake_expected_len, CfFailureKind,
    DesyncStrategyCache, SharedProtector, TelegramWsFailCache, TelegramWsStream, TlsClientProfile,
    WsRouteWinner,
};
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, Notify};

use super::caches::*;
use super::health_and_policy::*;
use super::pumps::*;
use super::tcp_compat_flow::*;
use super::types::*;

pub(super) struct CompatPhaseState {
    pub(super) node: NodeConfig,
    pub(super) compat: LocalCompatProfile,
    pub(super) eff_family: IpFamily,
    pub(super) dst_sa: SocketAddr,
    pub(super) app_pkg: Option<String>,
    pub(super) domain_rule_id: Option<String>,
    pub(super) effective_host: Option<String>,
    pub(super) is_tls_hello: bool,
    pub(super) is_plain_http: bool,
    pub(super) is_tg_dc: bool,
    pub(super) svc_cat: Option<&'static str>,
    pub(super) sni_group: Option<&'static str>,
    pub(super) prefer_direct: bool,
    pub(super) quality: QualityProfile,
    pub(super) attempt_timeout: Duration,
    pub(super) started: Instant,
    pub(super) pre_up_bytes: u64,
    pub(super) client_done: bool,
    pub(super) initial: Vec<u8>,
    pub(super) protector: SharedProtector,
    pub(super) desync_cache: Arc<DesyncStrategyCache>,
    pub(super) tg_ws_cache: Arc<TelegramWsFailCache>,
    pub(super) gfe_cache: Arc<RuntimeVipFailover>,
    pub(super) to_upstream_rx: mpsc::Receiver<Vec<u8>>,
    pub(super) from_upstream_tx: mpsc::Sender<Vec<u8>>,
    pub(super) wake: Arc<Notify>,
    pub(super) tel_tx: mpsc::Sender<TelemetryMsg>,
    pub(super) sid: SessionId,
    pub(super) ngen: NetworkGeneration,
    pub(super) pver: PolicyVersion,
}

pub(super) struct InitialCompatArgs {
    pub(super) node: NodeConfig,
    pub(super) compat: LocalCompatProfile,
    pub(super) eff_family: IpFamily,
    pub(super) dst_sa: SocketAddr,
    pub(super) app_pkg: Option<String>,
    pub(super) domain_rule_id: Option<String>,
    pub(super) resolved_domain: Option<String>,
    pub(super) prefer_direct: bool,
    pub(super) quality: QualityProfile,
    pub(super) attempt_timeout: Duration,
    pub(super) started: Instant,
    pub(super) pre_up_bytes: u64,
    pub(super) client_done: bool,
    pub(super) initial: Vec<u8>,
    pub(super) extra_roots: Vec<Vec<u8>>,
    pub(super) protector: SharedProtector,
    pub(super) desync_cache: Arc<DesyncStrategyCache>,
    pub(super) tg_ws_cache: Arc<TelegramWsFailCache>,
    pub(super) gfe_cache: Arc<RuntimeVipFailover>,
    pub(super) to_upstream_rx: mpsc::Receiver<Vec<u8>>,
    pub(super) from_upstream_tx: mpsc::Sender<Vec<u8>>,
    pub(super) wake: Arc<Notify>,
    pub(super) tel_tx: mpsc::Sender<TelemetryMsg>,
    pub(super) sid: SessionId,
    pub(super) ngen: NetworkGeneration,
    pub(super) pver: PolicyVersion,
}

pub(super) async fn try_tg_connectivity_or_wa(args: InitialCompatArgs) -> Option<CompatPhaseState> {
    let InitialCompatArgs {
        node,
        compat,
        eff_family,
        dst_sa,
        app_pkg,
        domain_rule_id,
        resolved_domain,
        prefer_direct,
        quality,
        attempt_timeout,
        started,
        mut pre_up_bytes,
        mut client_done,
        mut initial,
        extra_roots,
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
    } = args;
    // Telegram MTProto-over-WebSocket bridge (wss://kws{dc}.web.telegram.org/apiws)
    if compat.telegram_ws_bridge && is_telegram_dc_ip(dst_sa.ip()) {
        if initial.len() < 64 && !client_done {
            let deadline = tokio::time::Instant::now() + Duration::from_millis(250);
            while initial.len() < 64 {
                match tokio::time::timeout_at(deadline, to_upstream_rx.recv()).await {
                    Ok(Some(more)) if !more.is_empty() => {
                        pre_up_bytes = pre_up_bytes.saturating_add(more.len() as u64);
                        initial.extend_from_slice(&more);
                    }
                    Ok(Some(_)) | Ok(None) => {
                        client_done = true;
                        break;
                    }
                    Err(_) => break,
                }
            }
        }
        if let Some(mut mtproto) = parse_and_patch_mtproto_init(&initial, dst_sa.ip()) {
            if !tg_ws_cache.is_cooling_down(ngen, mtproto.dc_id, mtproto.is_media) {
                let tls_profile = TlsClientProfile {
                    classical_curves_only: false,
                    extra_roots_pem: extra_roots.to_vec(),
                    alpn_http11: true,
                    alpn_h2: false,
                };
                let skip_direct = tg_ws_cache.is_direct_blocked(ngen);
                let preferred = tg_ws_cache.preferred_winner(ngen, mtproto.dc_id, mtproto.is_media);
                if let Ok((mut ws, winner, direct_tcp_blocked)) =
                    TelegramWsStream::connect_with_winner(
                        bootfi_transport::TelegramWsConnectReq {
                            dst_ip: dst_sa.ip(),
                            dc_id: mtproto.dc_id,
                            is_media: mtproto.is_media,
                            compat: &compat,
                            tls_profile: &tls_profile,
                            timeout: attempt_timeout,
                            use_desync: true,
                            skip_direct,
                            preferred,
                        },
                        protector.as_ref(),
                    )
                    .await
                {
                    if direct_tcp_blocked {
                        tg_ws_cache.mark_direct_blocked(ngen, Duration::from_secs(120));
                    }
                    let winner_cf_domain = match &winner {
                        WsRouteWinner::CfProxy { domain, .. } => Some(domain.clone()),
                        _ => None,
                    };
                    let winner_label = match &winner {
                        WsRouteWinner::CfProxy { port, .. } => format!("cf_ws{port}"),
                        WsRouteWinner::CustomRelay { .. } => "ws_relay".to_string(),
                        WsRouteWinner::Direct { .. } => "ws_direct".to_string(),
                    };
                    tg_ws_cache.record_success(ngen, mtproto.dc_id, mtproto.is_media);
                    tg_ws_cache.record_winner(ngen, mtproto.dc_id, mtproto.is_media, winner);
                    let mut init_ok = ws.send_binary(&mtproto.patched_init[..64]).await.is_ok();
                    if init_ok && mtproto.patched_init.len() > 64 {
                        let tail = &mtproto.patched_init[64..];
                        let tail_parts = match mtproto.splitter.as_mut() {
                            Some(sp) => sp.split_chunk(tail),
                            None => vec![tail.to_vec()],
                        };
                        for part in tail_parts {
                            if ws.send_binary(&part).await.is_err() {
                                init_ok = false;
                                break;
                            }
                        }
                    }
                    if init_ok {
                        let rtt = started.elapsed().as_millis() as u32;
                        let (ws_up, ws_down, ws_fail) = pump_telegram_ws_stream(
                            &mut ws,
                            mtproto.splitter,
                            &mut to_upstream_rx,
                            &from_upstream_tx,
                            &wake,
                            pre_up_bytes,
                        )
                        .await;
                        if ws_down == 0
                            || matches!(
                                ws_fail,
                                Some(FailureClass::BlackholeZeroDownstream | FailureClass::Network)
                            )
                        {
                            tg_ws_cache.clear_winner(ngen, mtproto.dc_id, mtproto.is_media);
                            if let Some(ref cf_dom) = winner_cf_domain {
                                global_cf_proxy_pool().record_failure(
                                    mtproto.dc_id,
                                    cf_dom,
                                    CfFailureKind::Timeout,
                                );
                            }
                        }
                        emit_service_health_update(
                            &tel_tx,
                            EmitServiceHealthInput {
                                epoch: (ngen, pver),
                                service_category: Some(
                                    bootfi_transport::service_role::telegram_role(
                                        mtproto.dc_id,
                                        mtproto.is_media,
                                    ),
                                ),
                                strategy_name: Some(winner_label),
                                failed_explicit_strategy: None,
                                down_bytes: ws_down,
                                midstream_stall: ws_down == 0 && ws_fail.is_some(),
                                used_fallback: false,
                                failure: ws_fail,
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
                                up_bytes: ws_up,
                                down_bytes: ws_down,
                                is_one_way: false,
                                failure: ws_fail,
                            })
                            .await;
                        return None;
                    }
                    if let Some(ref cf_dom) = winner_cf_domain {
                        global_cf_proxy_pool().record_failure(
                            mtproto.dc_id,
                            cf_dom,
                            CfFailureKind::WebSocket,
                        );
                    }
                    emit_service_health_update(
                        &tel_tx,
                        EmitServiceHealthInput {
                            epoch: (ngen, pver),
                            service_category: Some(bootfi_transport::service_role::telegram_role(
                                mtproto.dc_id,
                                mtproto.is_media,
                            )),
                            strategy_name: Some(winner_label),
                            failed_explicit_strategy: None,
                            down_bytes: 0,
                            midstream_stall: false,
                            used_fallback: false,
                            failure: Some(FailureClass::Network),
                        },
                    )
                    .await;
                } else {
                    emit_service_health_update(
                        &tel_tx,
                        EmitServiceHealthInput {
                            epoch: (ngen, pver),
                            service_category: Some(bootfi_transport::service_role::telegram_role(
                                mtproto.dc_id,
                                mtproto.is_media,
                            )),
                            strategy_name: compat
                                .sni_strategy_map
                                .get("telegram")
                                .map(|m| strategy_name(resolve_strategy(*m, None)).to_string()),
                            failed_explicit_strategy: None,
                            down_bytes: 0,
                            midstream_stall: false,
                            used_fallback: false,
                            failure: Some(FailureClass::NodeUnavailable),
                        },
                    )
                    .await;
                }
                tg_ws_cache.clear_winner(ngen, mtproto.dc_id, mtproto.is_media);
                tg_ws_cache.record_failure(ngen, mtproto.dc_id, mtproto.is_media);
            }
        }
    }

    let sni_host = extract_tls_sni_host(&initial);
    let http_host = extract_http_host_header(&initial);
    let is_plain_http = http_host.is_some();
    let effective_host = sni_host.clone().or(resolved_domain);
    let is_tls_hello = tls_client_hello_expected_len(&initial).is_some();
    let is_connectivity_probe = is_connectivity_204_http_request(&initial)
        || effective_host
            .as_deref()
            .is_some_and(is_os_connectivity_check_host)
        || http_host
            .as_deref()
            .is_some_and(is_os_connectivity_check_host);
    if is_connectivity_probe && !is_tls_hello {
        match connect_tcp_protected_with_opts(
            dst_sa,
            attempt_timeout,
            protector.as_ref(),
            true,
            None,
            None,
        )
        .await
        {
            Ok(mut s) => {
                if s.write_all(&initial).await.is_err() || s.flush().await.is_err() {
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
                    return None;
                }
                if client_done {
                    let _ = s.shutdown().await;
                }
                let rtt = started.elapsed().as_millis() as u32;
                let (total_up, total_down, failure, _) = pump_tcp_stream_inner(
                    &mut s,
                    &mut to_upstream_rx,
                    &from_upstream_tx,
                    &wake,
                    TcpPumpOpts {
                        compat: None,
                        first_write: false,
                        initial_up: pre_up_bytes,
                        initial_down: 0,
                        restore_clamp_at_bytes: None,
                        enable_16k_stall_watchdog: false,
                        idle_timeout: TCP_READ_IDLE_TIMEOUT,
                        is_video_quality: false,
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
                        failure: Some(e.failure_class()),
                    })
                    .await;
            }
        }
        return None;
    }
    let prefer_direct = prefer_direct || (is_connectivity_probe && is_tls_hello);
    let is_tg_dc = is_telegram_dc_ip(dst_sa.ip());
    let svc_cat = classify_flow_service(
        effective_host.as_deref(),
        dst_sa.ip(),
        app_pkg.as_deref(),
        domain_rule_id.as_deref(),
    );
    let svc_cat = svc_cat.map(|category| {
        bootfi_transport::service_role::service_role(
            category,
            effective_host.as_deref().unwrap_or_default(),
            Some(dst_sa.ip()),
        )
    });
    let sni_group = effective_host
        .as_deref()
        .map(classify_sni_category)
        .or_else(|| is_tg_dc.then_some("telegram"));

    // WhatsApp Noise_XX / ED chat connections are strict binary framing: pass through unmodified
    // with no OOB/TTL/split/MSS clamping, no 12s midstream-stall kill, and 300s mobile idle timeout.
    // Guard host-based matching with `!is_tls_hello && !is_plain_http` so TLS/HTTP still work properly.
    let is_wa_noise_chat = should_bypass_desync_for_whatsapp_chat(
        &initial,
        is_tls_hello,
        is_plain_http,
        effective_host.as_deref(),
        dst_sa.port(),
        svc_cat,
    );
    if is_wa_noise_chat {
        let allow_v6 = gfe_cache.allow_ipv6.load(Ordering::Relaxed);
        let mut wa_addrs = Vec::with_capacity(5);
        wa_addrs.push(dst_sa);
        for fb in bootfi_transport::whatsapp_chat_fallback_addrs_with_family(
            dst_sa.ip(),
            dst_sa.port(),
            allow_v6,
        )
        .into_iter()
        .take(4)
        {
            if !wa_addrs.contains(&fb) {
                wa_addrs.push(fb);
            }
        }
        let mut connected_ok: Option<(TcpStream, Vec<u8>)> = None;
        let mut last_wa_fail = FailureClass::Network;
        let mut replay_buf = initial.clone();
        let mut can_replay_handshake = true;
        let total_wa_addrs = wa_addrs.len();
        for (idx, addr) in wa_addrs.into_iter().enumerate() {
            let try_timeout = if idx == 0 {
                attempt_timeout.min(Duration::from_millis(2200))
            } else {
                attempt_timeout.min(Duration::from_millis(1600))
            };
            let mut s = match connect_tcp_protected_with_opts(
                addr,
                try_timeout,
                protector.as_ref(),
                true,
                None,
                None,
            )
            .await
            {
                Ok(stream) => stream,
                Err(e) => {
                    last_wa_fail = e.failure_class();
                    continue;
                }
            };
            if s.write_all(&replay_buf).await.is_err() || s.flush().await.is_err() {
                last_wa_fail = FailureClass::Network;
                let retryable = can_replay_handshake
                    && whatsapp_noise_handshake_expected_len(&replay_buf)
                        .is_some_and(|exp| replay_buf.len() == exp);
                if retryable && idx + 1 < total_wa_addrs {
                    continue;
                }
                break;
            }
            if client_done {
                let _ = s.shutdown().await;
                connected_ok = Some((s, Vec::new()));
                break;
            }
            let mut first_rx = vec![0u8; 4096];
            let hard_deadline = tokio::time::Instant::now() + Duration::from_millis(4500);
            let mut response_deadline =
                (tokio::time::Instant::now() + Duration::from_millis(2500)).min(hard_deadline);
            let mut retry_next_addr = false;
            let mut fatal_no_retry = false;
            loop {
                tokio::select! {
                    _ = from_upstream_tx.closed() => {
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
                        return None;
                    }
                    chunk = to_upstream_rx.recv(), if !client_done => {
                        match chunk {
                            Some(data) if data.is_empty() => {
                                client_done = true;
                                let _ = s.shutdown().await;
                            }
                            Some(data) => {
                                pre_up_bytes = pre_up_bytes.saturating_add(data.len() as u64);
                                if can_replay_handshake
                                    && replay_buf.len().saturating_add(data.len()) <= 16_384
                                {
                                    replay_buf.extend_from_slice(&data);
                                } else {
                                    can_replay_handshake = false;
                                }
                                if s.write_all(&data).await.is_err() || s.flush().await.is_err() {
                                    last_wa_fail = FailureClass::Network;
                                    let retryable = can_replay_handshake
                                        && whatsapp_noise_handshake_expected_len(&replay_buf)
                                            .is_some_and(|exp| replay_buf.len() == exp);
                                    if retryable && idx + 1 < total_wa_addrs {
                                        retry_next_addr = true;
                                    } else {
                                        fatal_no_retry = true;
                                    }
                                    break;
                                }
                                response_deadline = (tokio::time::Instant::now() + Duration::from_millis(2500)).min(hard_deadline);
                            }
                            None => {
                                client_done = true;
                                let _ = s.shutdown().await;
                            }
                        }
                    }
                    res = s.read(&mut first_rx) => {
                        match res {
                            Ok(n) if n > 0 => {
                                connected_ok = Some((s, first_rx[..n].to_vec()));
                                break;
                            }
                            Ok(_) | Err(_) => {
                                last_wa_fail = FailureClass::Network;
                                let retryable = can_replay_handshake
                                    && whatsapp_noise_handshake_expected_len(&replay_buf)
                                        .is_some_and(|exp| replay_buf.len() == exp);
                                if retryable && idx + 1 < total_wa_addrs {
                                    retry_next_addr = true;
                                } else {
                                    fatal_no_retry = true;
                                }
                                break;
                            }
                        }
                    }
                    _ = tokio::time::sleep_until(response_deadline) => {
                        let retryable = can_replay_handshake
                            && whatsapp_noise_handshake_expected_len(&replay_buf)
                                .is_some_and(|exp| replay_buf.len() == exp);
                        if retryable && idx + 1 < total_wa_addrs {
                            last_wa_fail = FailureClass::BlackholeZeroDownstream;
                            retry_next_addr = true;
                        } else if !retryable {
                            // Server hasn't spoken yet and we do not have a complete retryable ClientHello;
                            // hand the live socket straight to pump_tcp_stream_inner instead of killing it.
                            connected_ok = Some((s, Vec::new()));
                        } else {
                            last_wa_fail = FailureClass::BlackholeZeroDownstream;
                            fatal_no_retry = true;
                        }
                        break;
                    }
                }
            }
            if connected_ok.is_some() || fatal_no_retry {
                break;
            }
            if retry_next_addr {
                continue;
            }
        }
        if let Some((mut s, first_bytes)) = connected_ok {
            let initial_down = first_bytes.len() as u64;
            if !first_bytes.is_empty() {
                if from_upstream_tx.send(first_bytes).await.is_err() {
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
                            down_bytes: initial_down,
                            is_one_way: false,
                            failure: Some(FailureClass::ClientCancelled),
                        })
                        .await;
                    return None;
                }
                wake.notify_one();
            }
            let rtt = started.elapsed().as_millis() as u32;
            let (total_up, total_down, failure, _) = pump_tcp_stream_inner(
                &mut s,
                &mut to_upstream_rx,
                &from_upstream_tx,
                &wake,
                TcpPumpOpts {
                    compat: None,
                    first_write: false,
                    initial_up: pre_up_bytes,
                    initial_down,
                    restore_clamp_at_bytes: None,
                    enable_16k_stall_watchdog: false,
                    idle_timeout: TCP_CHAT_IDLE_TIMEOUT,
                    is_video_quality: false,
                },
            )
            .await;
            let eff_failure = failure.or_else(|| {
                (total_down == 0 && !client_done).then_some(FailureClass::BlackholeZeroDownstream)
            });
            emit_service_health_update(
                &tel_tx,
                EmitServiceHealthInput {
                    epoch: (ngen, pver),
                    service_category: svc_cat,
                    strategy_name: Some("direct".to_string()),
                    failed_explicit_strategy: None,
                    down_bytes: total_down,
                    midstream_stall: false,
                    used_fallback: false,
                    failure: eff_failure,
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
                    failure: eff_failure,
                })
                .await;
        } else {
            let _ = from_upstream_tx.send(Vec::new()).await;
            wake.notify_one();
            emit_service_health_update(
                &tel_tx,
                EmitServiceHealthInput {
                    epoch: (ngen, pver),
                    service_category: svc_cat,
                    strategy_name: Some("direct".to_string()),
                    failed_explicit_strategy: None,
                    down_bytes: 0,
                    midstream_stall: false,
                    used_fallback: false,
                    failure: Some(last_wa_fail),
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
                    failure: Some(last_wa_fail),
                })
                .await;
        }
        return None;
    }

    Some(CompatPhaseState {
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
        to_upstream_rx,
        from_upstream_tx,
        wake,
        tel_tx,
        sid,
        ngen,
        pver,
    })
}
