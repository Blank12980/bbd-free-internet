use bootfi_model::{
    is_private_or_lan_ip, FailureClass, IpFamily, LocalCompatProfile, NetworkGeneration,
    NodeConfig, PolicyVersion, ProfileConfig, QualityProfile, SessionId, TcpDesyncMode,
    TransportProto,
};
use bootfi_transport::{
    connect_tcp_protected, connect_tcp_protected_with_opts, extract_tls_sni_host,
    is_cloudflare_discord_eligible_host, is_google_gfe_eligible_host, is_whatsapp_chat_host,
    is_whatsapp_mmx_eligible_host, resolve_sni_override_mode, telegram_dc_mtproto_fallback_addrs,
    telegram_ip_to_dc, whatsapp_chat_fallback_addrs_with_family,
    whatsapp_noise_handshake_incomplete, DesyncStrategyCache, SharedProtector, TelegramWsFailCache,
    CLOUDFLARE_ALT_HTTPS_PORTS,
};
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, Notify};

use super::health_and_policy::*;
use super::pumps::*;
use super::tcp_compat_auto::*;
use super::tcp_compat_explicit::*;
use super::tcp_compat_tg_wa::*;
use super::types::*;

pub(super) async fn collect_tls_client_hello_tail(
    initial: &mut Vec<u8>,
    to_upstream: &mut mpsc::Receiver<Vec<u8>>,
    up_bytes: &mut u64,
    client_done: &mut bool,
) {
    if bootfi_transport::client_hello_incomplete(initial) {
        let deadline = tokio::time::Instant::now() + Duration::from_millis(250);
        while bootfi_transport::client_hello_incomplete(initial) {
            match tokio::time::timeout_at(deadline, to_upstream.recv()).await {
                Ok(Some(more)) if !more.is_empty() => {
                    *up_bytes = up_bytes.saturating_add(more.len() as u64);
                    initial.extend_from_slice(&more);
                }
                Ok(Some(_)) | Ok(None) => {
                    *client_done = true;
                    break;
                }
                Err(_) => break,
            }
        }
    }
}

pub(super) async fn collect_whatsapp_noise_handshake_tail(
    initial: &mut Vec<u8>,
    to_upstream: &mut mpsc::Receiver<Vec<u8>>,
    up_bytes: &mut u64,
    client_done: &mut bool,
) {
    if whatsapp_noise_handshake_incomplete(initial) && !*client_done {
        let deadline = tokio::time::Instant::now() + Duration::from_millis(350);
        while whatsapp_noise_handshake_incomplete(initial)
            && initial.len() < 16_384
            && !*client_done
        {
            match tokio::time::timeout_at(deadline, to_upstream.recv()).await {
                Ok(Some(more)) if !more.is_empty() => {
                    *up_bytes = up_bytes.saturating_add(more.len() as u64);
                    initial.extend_from_slice(&more);
                }
                Ok(Some(_)) | Ok(None) => {
                    *client_done = true;
                    break;
                }
                Err(_) => break,
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn connect_tcp_with_fallbacks(
    dst_sa: SocketAddr,
    attempt_timeout: Duration,
    protector: &SharedProtector,
    tcp_mss: Option<u16>,
    tcp_window_clamp: Option<u32>,
    is_tg_dc: bool,
    sni_host: Option<&str>,
    gfe_cache: &RuntimeVipFailover,
    ngen: NetworkGeneration,
) -> Result<tokio::net::TcpStream, bootfi_transport::TransportError> {
    connect_tcp_with_fallbacks_inner(
        dst_sa,
        attempt_timeout,
        protector,
        tcp_mss,
        tcp_window_clamp,
        is_tg_dc,
        sni_host,
        gfe_cache,
        ngen,
        443,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn connect_tcp_with_fallbacks_inner(
    dst_sa: SocketAddr,
    attempt_timeout: Duration,
    protector: &SharedProtector,
    tcp_mss: Option<u16>,
    tcp_window_clamp: Option<u32>,
    is_tg_dc: bool,
    sni_host: Option<&str>,
    gfe_cache: &RuntimeVipFailover,
    ngen: NetworkGeneration,
    gfe_trigger_port: u16,
) -> Result<tokio::net::TcpStream, bootfi_transport::TransportError> {
    let gfe_eligible =
        dst_sa.port() == gfe_trigger_port && sni_host.is_some_and(is_google_gfe_eligible_host);
    let wa_eligible = !gfe_eligible
        && dst_sa.port() == gfe_trigger_port
        && sni_host.is_some_and(is_whatsapp_mmx_eligible_host);
    let cf_eligible = !gfe_eligible
        && !wa_eligible
        && !is_private_or_lan_ip(dst_sa.ip())
        && dst_sa.port() == gfe_trigger_port
        && sni_host.is_some_and(is_cloudflare_discord_eligible_host);
    let wa_chat_eligible = !gfe_eligible
        && !wa_eligible
        && !cf_eligible
        && !is_private_or_lan_ip(dst_sa.ip())
        && (dst_sa.port() == 443 || dst_sa.port() == 5222)
        && sni_host.is_some_and(is_whatsapp_chat_host);
    if gfe_eligible {
        if let Some(cached_ip) = gfe_cache.gfe.cached_ip(ngen, dst_sa.ip()) {
            let allow_v6 = gfe_cache.allow_ipv6.load(Ordering::Relaxed);
            if allow_v6 || cached_ip.is_ipv4() {
                let cached_timeout = attempt_timeout.min(Duration::from_millis(1500));
                match connect_tcp_protected_with_opts(
                    SocketAddr::new(cached_ip, gfe_trigger_port),
                    cached_timeout,
                    protector.as_ref(),
                    true,
                    tcp_mss,
                    tcp_window_clamp,
                )
                .await
                {
                    Ok(s) => return Ok(s),
                    Err(_) => gfe_cache.gfe.invalidate_gfe_ip(ngen, cached_ip),
                }
            }
        }
    } else if wa_eligible {
        if let Some(cached_ip) = gfe_cache.wa.cached_ip(ngen, dst_sa.ip()) {
            let allow_v6 = gfe_cache.allow_ipv6.load(Ordering::Relaxed);
            if allow_v6 || cached_ip.is_ipv4() {
                let cached_timeout = attempt_timeout.min(Duration::from_millis(1500));
                match connect_tcp_protected_with_opts(
                    SocketAddr::new(cached_ip, gfe_trigger_port),
                    cached_timeout,
                    protector.as_ref(),
                    true,
                    tcp_mss,
                    tcp_window_clamp,
                )
                .await
                {
                    Ok(s) => return Ok(s),
                    Err(_) => gfe_cache.wa.invalidate_vip_ip(ngen, cached_ip),
                }
            }
        }
    } else if cf_eligible {
        let allow_v6 = gfe_cache.allow_ipv6.load(Ordering::Relaxed);
        for edge in gfe_cache
            .cf
            .cached_for_blocked_filtered(Some(dst_sa.ip()), &CLOUDFLARE_ALT_HTTPS_PORTS, allow_v6)
            .into_iter()
            .take(2)
        {
            let cached_timeout = attempt_timeout.min(Duration::from_millis(1400));
            match connect_tcp_protected_with_opts(
                edge,
                cached_timeout,
                protector.as_ref(),
                true,
                tcp_mss,
                tcp_window_clamp,
            )
            .await
            {
                Ok(s) => return Ok(s),
                Err(_) => gfe_cache.cf.invalidate(edge),
            }
        }
    }

    let first_timeout = if gfe_eligible || wa_eligible || cf_eligible || wa_chat_eligible {
        attempt_timeout.min(Duration::from_millis(1200))
    } else {
        attempt_timeout
    };
    match connect_tcp_protected_with_opts(
        dst_sa,
        first_timeout,
        protector.as_ref(),
        true,
        tcp_mss,
        tcp_window_clamp,
    )
    .await
    {
        Ok(s) => Ok(s),
        Err(first_err) => {
            if gfe_eligible {
                let allow_v6 = gfe_cache.allow_ipv6.load(Ordering::Relaxed);
                if let Ok((stream, _gfe_ip)) = gfe_cache
                    .gfe
                    .resolve_and_connect_with_family(
                        ngen,
                        dst_sa.ip(),
                        gfe_trigger_port,
                        allow_v6,
                        attempt_timeout.min(Duration::from_millis(1800)),
                        Arc::clone(protector),
                        tcp_mss,
                        tcp_window_clamp,
                    )
                    .await
                {
                    return Ok(stream);
                }
            } else if wa_eligible {
                let allow_v6 = gfe_cache.allow_ipv6.load(Ordering::Relaxed);
                if let Ok((stream, _wa_ip)) = gfe_cache
                    .wa
                    .resolve_and_connect_with_family(
                        ngen,
                        dst_sa.ip(),
                        gfe_trigger_port,
                        allow_v6,
                        attempt_timeout.min(Duration::from_millis(1800)),
                        Arc::clone(protector),
                        tcp_mss,
                        tcp_window_clamp,
                    )
                    .await
                {
                    return Ok(stream);
                }
            } else if cf_eligible {
                let allow_v6 = gfe_cache.allow_ipv6.load(Ordering::Relaxed);
                let edges = gfe_cache
                    .cf
                    .get_or_discover_filtered(
                        Some(dst_sa.ip()),
                        &CLOUDFLARE_ALT_HTTPS_PORTS,
                        allow_v6,
                        attempt_timeout.min(Duration::from_millis(1600)),
                        Arc::clone(protector),
                    )
                    .await;
                let cf_timeout = attempt_timeout.min(Duration::from_millis(1600));
                for edge in edges.into_iter().take(3) {
                    if let Ok(s) = connect_tcp_protected_with_opts(
                        edge,
                        cf_timeout,
                        protector.as_ref(),
                        true,
                        tcp_mss,
                        tcp_window_clamp,
                    )
                    .await
                    {
                        gfe_cache.cf.record_success(Some(dst_sa.ip()), edge);
                        return Ok(s);
                    }
                    gfe_cache.cf.invalidate(edge);
                }
            } else if wa_chat_eligible {
                let allow_v6 = gfe_cache.allow_ipv6.load(Ordering::Relaxed);
                let alt_timeout = attempt_timeout.min(Duration::from_millis(1600));
                for alt_sa in
                    whatsapp_chat_fallback_addrs_with_family(dst_sa.ip(), dst_sa.port(), allow_v6)
                        .into_iter()
                        .take(4)
                {
                    if let Ok(s) = connect_tcp_protected_with_opts(
                        alt_sa,
                        alt_timeout,
                        protector.as_ref(),
                        true,
                        tcp_mss,
                        tcp_window_clamp,
                    )
                    .await
                    {
                        return Ok(s);
                    }
                }
            }
            if is_tg_dc {
                let dc_id = telegram_ip_to_dc(dst_sa.ip())
                    .map(|(dc, _)| dc)
                    .unwrap_or(2);
                let alt_timeout = attempt_timeout.min(Duration::from_millis(1800));
                for alt_sa in telegram_dc_mtproto_fallback_addrs(dc_id, dst_sa)
                    .into_iter()
                    .take(4)
                {
                    if let Ok(s) = connect_tcp_protected_with_opts(
                        alt_sa,
                        alt_timeout,
                        protector.as_ref(),
                        true,
                        tcp_mss,
                        tcp_window_clamp,
                    )
                    .await
                    {
                        return Ok(s);
                    }
                }
            }
            Err(first_err)
        }
    }
}

pub(super) fn should_bypass_desync_for_whatsapp_chat(
    initial: &[u8],
    is_tls_hello: bool,
    is_plain_http: bool,
    effective_host: Option<&str>,
    dst_port: u16,
    svc_cat: Option<&str>,
) -> bool {
    bootfi_transport::is_whatsapp_noise_handshake(initial)
        || (!is_tls_hello && !is_plain_http && effective_host.is_some_and(is_whatsapp_chat_host))
        || (!is_tls_hello
            && !is_plain_http
            && (dst_port == 443 || dst_port == 5222)
            && svc_cat.is_some_and(|c| c.starts_with("whatsapp")))
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_local_compat_tcp_flow(
    node: NodeConfig,
    compat: LocalCompatProfile,
    eff_family: IpFamily,
    dst_sa: SocketAddr,
    app_pkg: Option<String>,
    resolved_domain: Option<String>,
    profile: Option<Arc<ProfileConfig>>,
    quality: QualityProfile,
    timeout: Duration,
    extra_roots: &[Vec<u8>],
    protector: SharedProtector,
    desync_cache: Arc<DesyncStrategyCache>,
    tg_ws_cache: Arc<TelegramWsFailCache>,
    gfe_cache: Arc<RuntimeVipFailover>,
    mut to_upstream_rx: mpsc::Receiver<Vec<u8>>,
    from_upstream_tx: mpsc::Sender<Vec<u8>>,
    wake: Arc<Notify>,
    tel_tx: mpsc::Sender<TelemetryMsg>,
    sid: SessionId,
    ngen: NetworkGeneration,
    pver: PolicyVersion,
) {
    let attempt_timeout = timeout.min(Duration::from_secs(4));
    let started = Instant::now();
    let mut pre_up_bytes = 0u64;
    let mut client_done = false;

    let first_chunk = tokio::select! {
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
                up_bytes: 0,
                down_bytes: 0,
                is_one_way: false,
                failure: Some(FailureClass::ClientCancelled),
            }).await;
            return;
        }
        res = tokio::time::timeout(Duration::from_millis(300), to_upstream_rx.recv()) => res,
    };

    let mut initial = match first_chunk {
        Ok(Some(data)) if !data.is_empty() => {
            pre_up_bytes = pre_up_bytes.saturating_add(data.len() as u64);
            data
        }
        Ok(Some(_)) | Ok(None) => {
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
                    up_bytes: 0,
                    down_bytes: 0,
                    is_one_way: false,
                    failure: Some(FailureClass::ClientCancelled),
                })
                .await;
            return;
        }
        Err(_) => {
            // Server-speaks-first protocol (300ms without client bytes): connect normally.
            match connect_tcp_protected(dst_sa, attempt_timeout, protector.as_ref(), true).await {
                Ok(mut s) => {
                    let rtt = started.elapsed().as_millis() as u32;
                    let (up_b, down_b, failure, _) = pump_tcp_stream_inner(
                        &mut s,
                        &mut to_upstream_rx,
                        &from_upstream_tx,
                        &wake,
                        Some(&compat),
                        true,
                        0,
                        0,
                        None,
                        false,
                        TCP_CHAT_IDLE_TIMEOUT,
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
                            up_bytes: up_b,
                            down_bytes: down_b,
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
                            up_bytes: 0,
                            down_bytes: 0,
                            is_one_way: false,
                            failure: Some(e.failure_class()),
                        })
                        .await;
                }
            }
            return;
        }
    };

    collect_tls_client_hello_tail(
        &mut initial,
        &mut to_upstream_rx,
        &mut pre_up_bytes,
        &mut client_done,
    )
    .await;
    collect_whatsapp_noise_handshake_tail(
        &mut initial,
        &mut to_upstream_rx,
        &mut pre_up_bytes,
        &mut client_done,
    )
    .await;

    let sni_or_domain = extract_tls_sni_host(&initial).or_else(|| resolved_domain.clone());
    let prefer_direct = profile.as_deref().is_some_and(|p| {
        compute_base_direct_ok(
            p,
            app_pkg.as_deref(),
            sni_or_domain.as_deref(),
            &compat.sni_strategy_map,
        )
    });
    continue_local_compat_tcp_with_initial(
        node,
        compat,
        eff_family,
        dst_sa,
        app_pkg,
        None,
        resolved_domain,
        prefer_direct,
        quality,
        attempt_timeout,
        started,
        pre_up_bytes,
        client_done,
        initial,
        extra_roots,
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
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn continue_local_compat_tcp_with_initial(
    node: NodeConfig,
    compat: LocalCompatProfile,
    eff_family: IpFamily,
    dst_sa: SocketAddr,
    app_pkg: Option<String>,
    domain_rule_id: Option<String>,
    resolved_domain: Option<String>,
    prefer_direct: bool,
    quality: QualityProfile,
    attempt_timeout: Duration,
    started: Instant,
    pre_up_bytes: u64,
    client_done: bool,
    initial: Vec<u8>,
    extra_roots: &[Vec<u8>],
    protector: SharedProtector,
    desync_cache: Arc<DesyncStrategyCache>,
    tg_ws_cache: Arc<TelegramWsFailCache>,
    gfe_cache: Arc<RuntimeVipFailover>,
    to_upstream_rx: mpsc::Receiver<Vec<u8>>,
    from_upstream_tx: mpsc::Sender<Vec<u8>>,
    wake: Arc<Notify>,
    tel_tx: mpsc::Sender<TelemetryMsg>,
    sid: SessionId,
    ngen: NetworkGeneration,
    pver: PolicyVersion,
) {
    let app_pkg_ref = app_pkg.clone();
    let Some(mut st) = try_tg_connectivity_or_wa(InitialCompatArgs {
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
        pre_up_bytes,
        client_done,
        initial,
        extra_roots: extra_roots.to_vec(),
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
    .await
    else {
        return;
    };
    let cache_key = st.effective_host.as_deref().or(st.svc_cat).or(st.sni_group);
    let inband_proto = if st.is_tls_hello {
        bootfi_model::IrProtocolContext::Tls
    } else if st.is_plain_http {
        bootfi_model::IrProtocolContext::Http
    } else {
        bootfi_model::IrProtocolContext::Any
    };
    let inband_host_buf = st.dst_sa.ip().to_string();
    let _inband_host = st
        .effective_host
        .as_deref()
        .or(cache_key)
        .unwrap_or(inband_host_buf.as_str());
    let effective_mode =
        resolve_sni_override_mode(st.effective_host.as_deref(), &st.compat.sni_strategy_map)
            .or_else(|| {
                if st.is_tg_dc {
                    st.compat
                        .sni_strategy_map
                        .iter()
                        .find(|(k, _)| k.trim().eq_ignore_ascii_case("telegram"))
                        .map(|(_, &m)| m)
                } else {
                    None
                }
            })
            .unwrap_or(st.compat.desync_mode);

    if st.is_tls_hello
        && !should_bypass_desync_for_whatsapp_chat(
            &st.initial,
            st.is_tls_hello,
            st.is_plain_http,
            st.effective_host.as_deref(),
            st.dst_sa.port(),
            app_pkg_ref.as_deref(),
        )
        && !st.gfe_cache.plugin_registry.is_empty()
    {
        let plugin_atts = st.gfe_cache.plugin_attachments.read().clone();
        if !plugin_atts.is_empty() {
            if let Some(plugin_dec) = crate::plugin_hooks::request_plugin_strategy_ir(
                &st.gfe_cache.plugin_registry,
                &plugin_atts,
                st.effective_host.as_deref(),
                st.dst_sa,
                TransportProto::Tcp,
                inband_proto,
                0,
                app_pkg_ref.as_deref(),
                None,
                None,
            )
            .await
            {
                if let Some(mode_str) = plugin_dec.desync_mode.as_deref() {
                    if let Some(parsed_mode) = parse_plugin_desync_mode(mode_str) {
                        st.compat.desync_mode = parsed_mode;
                    }
                }
                if let Some(mss) = plugin_dec.tcp_mss {
                    st.compat.tcp_mss = Some(mss.clamp(88, 1460));
                }
                if let Some(first_split) = plugin_dec.custom_splits.first().copied() {
                    st.compat.tcp_split_pos = Some(usize::from(first_split));
                }
                if let Some(ttl) = plugin_dec.fake_ttl {
                    st.compat.fake_ttl = ttl.clamp(1, 16);
                }
                if let Some(ir) = plugin_dec.strategy_ir {
                    if let Ok(mut stream) = connect_tcp_protected(
                        st.dst_sa,
                        st.attempt_timeout,
                        st.protector.as_ref(),
                        true,
                    )
                    .await
                    {
                        let ir_ctx = bootfi_transport::IrExecutionContext {
                            protocol: inband_proto,
                            dst_port: Some(st.dst_sa.port()),
                            ..bootfi_transport::IrExecutionContext::default()
                        };
                        if bootfi_transport::execute_strategy_ir_tcp(
                            &mut stream,
                            &ir,
                            &st.initial,
                            &ir_ctx,
                        )
                        .await
                        .is_ok()
                        {
                            let rtt = st.started.elapsed().as_millis() as u32;
                            let (up_b, down_b, failure, _) = pump_tcp_stream_inner(
                                &mut stream,
                                &mut st.to_upstream_rx,
                                &st.from_upstream_tx,
                                &st.wake,
                                Some(&st.compat),
                                false,
                                st.pre_up_bytes,
                                0,
                                None,
                                false,
                                TCP_READ_IDLE_TIMEOUT,
                            )
                            .await;
                            if down_b == 0 && failure.is_some() {
                                tracing::debug!(
                                    node_id = %st.node.id,
                                    "plugin strategy IR produced 0 downstream bytes; falling through to AUTO cascade"
                                );
                            } else {
                                let _ = st
                                    .tel_tx
                                    .send(TelemetryMsg::FlowOutcome {
                                        node_id: st.node.id,
                                        session_id: st.sid,
                                        net_gen: st.ngen,
                                        policy_ver: st.pver,
                                        proto: TransportProto::Tcp,
                                        family: st.eff_family,
                                        quality: st.quality,
                                        rtt_ms: Some(rtt),
                                        jitter_ms: None,
                                        up_bytes: up_b,
                                        down_bytes: down_b,
                                        is_one_way: false,
                                        failure,
                                    })
                                    .await;
                                return;
                            }
                        }
                    }
                }
            }
        }
    }

    if st.prefer_direct || effective_mode == TcpDesyncMode::Auto {
        let cache_key = st
            .effective_host
            .as_deref()
            .or(st.svc_cat)
            .or(st.sni_group)
            .map(str::to_string);
        let inband_host_buf = st.dst_sa.ip().to_string();
        let inband_host = st
            .effective_host
            .clone()
            .or_else(|| cache_key.clone())
            .unwrap_or(inband_host_buf);
        run_auto_desync_mode(
            st,
            effective_mode,
            inband_proto,
            &inband_host,
            cache_key.as_deref(),
        )
        .await;
    } else {
        let cache_key = st
            .effective_host
            .as_deref()
            .or(st.svc_cat)
            .or(st.sni_group)
            .map(str::to_string);
        let inband_host_buf = st.dst_sa.ip().to_string();
        let inband_host = st
            .effective_host
            .clone()
            .or_else(|| cache_key.clone())
            .unwrap_or(inband_host_buf);
        run_explicit_desync_mode(
            st,
            effective_mode,
            inband_proto,
            &inband_host,
            cache_key.as_deref(),
        )
        .await;
    }
}
