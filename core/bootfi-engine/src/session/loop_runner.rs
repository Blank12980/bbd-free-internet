use crate::ip_parse::{is_ip_in_cidrs, parse_ip_packet, rewrite_packet_ip, L4Proto};
use crate::netstack::TcpUserspaceStack;
use crate::tun_io::TunHandle;
use bootfi_model::{
    CaptivePortalPolicy, EngineEventKind, EventRingBuffer, FailureClass, FlowKey, IpFamily,
    LanPolicy, QualityProfile, TransportProto,
};
use bootfi_policy::{
    Clock, FlowTransferStats, IngressStormSampler, RouteEngine, RouteOutcome, RouteSample,
};
use bootfi_transport::{
    has_dns_rebinding_answer, parse_dns_question, DesyncStrategyCache, DohConnectionPool,
    IsolatedDnsCache, SharedProtector, TelegramWsFailCache, TransportError,
};
use parking_lot::Mutex;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, Notify};

use super::caches::*;
use super::health_and_policy::*;
use super::loop_commands::*;
use super::state::*;
use super::types::*;

pub(super) async fn run_session_loop(
    cfg: BootfiSessionConfig,
    tun: TunHandle,
    protector: SharedProtector,
    owner_resolver: Arc<dyn OwnerResolver>,
    event_sink: Arc<dyn EventSink>,
    clock: Arc<dyn Clock>,
    mut cmd_rx: mpsc::Receiver<SessionCmd>,
) {
    let tun = Arc::new(tun);
    let (tun_out_tx, mut tun_out_rx) = mpsc::channel::<Vec<u8>>(1024);
    let (telemetry_tx, mut telemetry_rx) = mpsc::channel::<TelemetryMsg>(512);

    let pcap_ring = Arc::new(crate::pcap_ring::PcapRingBuffer::new(
        cfg.pcap_capture_enabled,
        cfg.pcap_redact_payload,
        256,
        512 * 1024,
    ));
    let pcap_ring_writer = Arc::clone(&pcap_ring);
    let tun_writer = Arc::clone(&tun);
    let (writer_dead_tx, mut writer_dead_rx) = oneshot::channel::<()>();
    let writer_task = tokio::spawn(async move {
        while let Some(pkt) = tun_out_rx.recv().await {
            pcap_ring_writer.record_l3_packet(&pkt);
            if tun_writer.send_packet(pkt).await.is_err() {
                let _ = writer_dead_tx.send(());
                break;
            }
        }
    });

    let now_ms = clock.now_ms();
    let route_engine = RouteEngine::new(
        cfg.session_id,
        cfg.network.generation,
        1,
        &cfg.profile.nodes,
    );
    let tun_dns_v4 = match cfg.tun_dns_ip {
        IpAddr::V4(v4) => v4,
        IpAddr::V6(_) => Ipv4Addr::new(10, 88, 0, 2),
    };
    let netstack = TcpUserspaceStack::new_with_tun_dns(
        usize::from(cfg.profile.mtu.tun_mtu),
        cfg.max_flows,
        cfg.max_total_queue_bytes,
        tun_dns_v4,
        now_ms,
    );
    let netstack_wake = Arc::new(Notify::new());

    let init_allow_ipv6 = cfg.profile.allow_ipv6 && cfg.network.has_ipv6;
    let shared_pool_caches = Arc::new(Mutex::new(HashMap::new()));
    let shared_inband_orchestrator =
        Arc::new(crate::inband_orchestrator::InBandOrchestrator::new());
    let plugin_registry = Arc::clone(&cfg.plugin_registry);
    let plugin_attachments = Arc::new(parking_lot::RwLock::new(cfg.profile.plugins.clone()));
    let mut cfg = cfg;
    if let Some(ref spec) = cfg.plugin_runtime_spec {
        let net_bridge = Arc::new(bootfi_transport::TransportPluginNetBridge::new(
            Arc::clone(&protector),
            cfg.tls_extra_roots_pem.clone(),
        ));
        let spec_c = spec.clone();
        let reg_c = Arc::clone(&plugin_registry);
        let atts_c = cfg.profile.plugins.clone();
        let sec_c = cfg.secrets.clone();
        let mut prof_c = cfg.profile;
        cfg.profile = tokio::task::spawn_blocking(move || {
            let summary = reg_c.load_from_runtime_spec(&spec_c, net_bridge);
            tracing::info!(
                loaded = summary.loaded.len(),
                rejected = summary.rejected.len(),
                "initialized WASM plugin registry"
            );
            reg_c.init_attachments(&atts_c, &sec_c);
            reg_c.enforce_plugin_tunnel_trust(&mut prof_c);
            prof_c
        })
        .await
        .unwrap_or_default();
    } else if !plugin_registry.is_empty() {
        let reg_c = Arc::clone(&plugin_registry);
        let atts_c = cfg.profile.plugins.clone();
        let sec_c = cfg.secrets.clone();
        let mut prof_c = cfg.profile;
        cfg.profile = tokio::task::spawn_blocking(move || {
            if !atts_c.is_empty() {
                reg_c.init_attachments(&atts_c, &sec_c);
            }
            reg_c.enforce_plugin_tunnel_trust(&mut prof_c);
            prof_c
        })
        .await
        .unwrap_or_default();
    }
    let plugin_event_tx = plugin_registry.spawn_event_dispatcher(Arc::clone(&plugin_attachments));
    let site_tracker = Arc::new(super::site_tracker::SiteActivityTracker::new());
    let mut state = SessionState {
        session_id: cfg.session_id,
        own_package_name: cfg.own_package_name,
        profile: Arc::new(cfg.profile),
        secrets: cfg.secrets,
        network: cfg.network,
        tun_client_ipv4: cfg.tun_client_ipv4,
        tun_dns_ip: cfg.tun_dns_ip,
        tun_dns_ipv6: cfg.tun_dns_ipv6,
        direct_dns_server: cfg.direct_dns_server,
        wg_dns_server: cfg.wg_dns_server,
        max_flows: cfg.max_flows,
        connect_timeout: cfg.connect_timeout,
        tls_extra_roots_pem: cfg.tls_extra_roots_pem,
        connect_addr_map: cfg.connect_addr_map,
        policy_version: 1,
        live_context_epoch: Arc::new(AtomicU64::new(1)),
        route_engine,
        netstack,
        netstack_wake: Arc::clone(&netstack_wake),
        tcp_flow_meta: HashMap::new(),
        wg_tunnels: HashMap::new(),
        next_wg_tunnel_id: 1,
        wg_flows: HashMap::new(),
        wg_dns_nat: Arc::new(Mutex::new(HashMap::new())),
        udp_nat: HashMap::new(),
        next_udp_nat_id: 1,
        dns_cache: Arc::new(IsolatedDnsCache::default()),
        dns_inflight_refresh: Arc::new(Mutex::new(HashSet::new())),
        doh_cache: Arc::new(DohWinnerCache::default()),
        doh_pool: Arc::new(DohConnectionPool::new()),
        domain_ip_cache: Arc::new(DomainIpCache::default()),
        dns_status: Arc::new(Mutex::new(None)),
        desync_cache: Arc::new(DesyncStrategyCache::default()),
        inband_orchestrator: Arc::clone(&shared_inband_orchestrator),
        pcap_ring,
        site_tracker: Arc::clone(&site_tracker),
        tg_ws_cache: Arc::new(TelegramWsFailCache::default()),
        gfe_cache: Arc::new(RuntimeVipFailover {
            allow_ipv6: AtomicBool::new(init_allow_ipv6),
            pool_caches: Arc::clone(&shared_pool_caches),
            inband: Arc::clone(&shared_inband_orchestrator),
            plugin_registry: Arc::clone(&plugin_registry),
            plugin_attachments: Arc::clone(&plugin_attachments),
            site_tracker,
            ..RuntimeVipFailover::default()
        }),
        proxy_pool_caches: shared_pool_caches,
        plugin_registry,
        plugin_attachments,
        plugin_event_tx,
        policy_hook_cache: HashMap::new(),
        next_stream_flow_id: Arc::new(AtomicU64::new(1)),
        dns_tasks: tokio::task::JoinSet::new(),
        storm_sampler: IngressStormSampler::new(),
        events: EventRingBuffer::new(128),
        blocked_flows: 0,
        total_up_bytes: 0,
        total_down_bytes: 0,
        direct_up_bytes: 0,
        direct_down_bytes: 0,
        local_compat_up_bytes: 0,
        local_compat_down_bytes: 0,
        tunnel_up_bytes: 0,
        tunnel_down_bytes: 0,
        direct_established_flows: 0,
        local_compat_established_flows: 0,
        tunnel_established_flows: 0,
        cancelled_flows: 0,
        queue_drop_full: 0,
        queue_drop_closed: 0,
        tun_handle: Arc::clone(&tun),
        power_state: RuntimePowerState::default(),
        dns_failed_flows: Arc::new(AtomicU64::new(0)),
        service_health: BTreeMap::new(),
        last_health_event_ms: BTreeMap::new(),
        recovery_events_remaining: BTreeMap::new(),
        protector,
        owner_resolver,
        event_sink,
        clock: Arc::clone(&clock),
        telemetry_tx,
        tun_out_tx,
    };

    // Session is now listening on TUN with validated rules active.
    state.emit_event(EngineEventKind::Ready);

    let stack_sleep = tokio::time::sleep(Duration::from_secs(30));
    tokio::pin!(stack_sleep);
    let wg_sleep = tokio::time::sleep(Duration::from_secs(2));
    tokio::pin!(wg_sleep);
    let mut next_wg_deadline: Option<tokio::time::Instant> = None;
    let mut stop_reply: Option<oneshot::Sender<()>> = None;
    let mut explicit_stop = false;

    loop {
        let now_loop = state.clock.now_ms();
        let next_stack_ms = state.netstack.next_poll_delay_ms(now_loop);
        let stack_armed = next_stack_ms.is_some();
        if let Some(delay_ms) = next_stack_ms {
            let bounded = delay_ms.min(30_000);
            stack_sleep
                .as_mut()
                .reset(tokio::time::Instant::now() + Duration::from_millis(bounded));
        }

        let wg_armed = !state.wg_tunnels.is_empty()
            || matches!(
                state.profile.captive_portal_policy,
                CaptivePortalPolicy::TemporaryBypass { .. }
            );
        let wg_interval = if state.power_state.device_idle {
            Duration::from_secs(60)
        } else if state.power_state.screen_off {
            Duration::from_secs(15)
        } else {
            Duration::from_secs(2)
        };
        if wg_armed {
            let desired = tokio::time::Instant::now() + wg_interval;
            if next_wg_deadline.is_none_or(|cur| desired < cur) {
                wg_sleep.as_mut().reset(desired);
                next_wg_deadline = Some(desired);
            }
        } else {
            next_wg_deadline = None;
        }

        tokio::select! {
            maybe_pkt = tun.recv_packet() => {
                match maybe_pkt {
                    Some(pkt) => {
                        state.pcap_ring.record_l3_packet(&pkt);
                        state.handle_tun_packet(pkt).await;
                    }
                    None => break,
                }
            }
            _ = &mut writer_dead_rx => {
                tracing::warn!(session_id = state.session_id, "TUN writer exited unexpectedly");
                break;
            }
            Some(cmd) = cmd_rx.recv() => {
                if handle_session_cmd(cmd, &mut state, &mut stop_reply, &mut explicit_stop).await {
                    break;
                }
            }
            Some(tel) = telemetry_rx.recv() => {
                match tel {
                    TelemetryMsg::FlowOutcome {
                        node_id,
                        session_id,
                        net_gen,
                        policy_ver,
                        proto,
                        family,
                        quality,
                        rtt_ms,
                        jitter_ms,
                        up_bytes,
                        down_bytes,
                        is_one_way,
                        failure,
                    } => {
                        state.total_up_bytes = state.total_up_bytes.saturating_add(up_bytes);
                        state.total_down_bytes = state.total_down_bytes.saturating_add(down_bytes);
                        if state.is_local_compat_node(&node_id) {
                            state.local_compat_up_bytes =
                                state.local_compat_up_bytes.saturating_add(up_bytes);
                            state.local_compat_down_bytes =
                                state.local_compat_down_bytes.saturating_add(down_bytes);
                            if failure.is_none() {
                                state.local_compat_established_flows =
                                    state.local_compat_established_flows.saturating_add(1);
                            }
                        } else if state.is_remote_tunnel(&node_id) {
                            state.tunnel_up_bytes = state.tunnel_up_bytes.saturating_add(up_bytes);
                            state.tunnel_down_bytes =
                                state.tunnel_down_bytes.saturating_add(down_bytes);
                            if failure.is_none() {
                                state.tunnel_established_flows =
                                    state.tunnel_established_flows.saturating_add(1);
                            }
                        } else {
                            state.direct_up_bytes = state.direct_up_bytes.saturating_add(up_bytes);
                            state.direct_down_bytes =
                                state.direct_down_bytes.saturating_add(down_bytes);
                            if failure.is_none() {
                                state.direct_established_flows =
                                    state.direct_established_flows.saturating_add(1);
                            }
                        }
                        if matches!(failure, Some(FailureClass::ClientCancelled)) {
                            state.cancelled_flows = state.cancelled_flows.saturating_add(1);
                        }
                        let now = state.clock.now_ms();
                        let skip_blackhole = failure.is_some_and(|f| {
                            f.is_neutral_to_node() || f.requires_user_fix()
                        });
                        let (bh, bh_health) = if skip_blackhole {
                            (false, None)
                        } else {
                            state
                                .route_engine
                                .record_flow_transfer_with_health(&FlowTransferStats {
                                    node_id: &node_id,
                                    session_id,
                                    net_gen,
                                    policy_ver,
                                    up_bytes,
                                    down_bytes,
                                    is_one_way,
                                    now_ms: now,
                                })
                        };
                        if let Some(new_health) = bh_health {
                            state.emit_event(EngineEventKind::NodeHealthChanged {
                                node_id: node_id.clone(),
                                health: new_health,
                                failure_class: Some(FailureClass::BlackholeZeroDownstream),
                            });
                        }
                        if !bh {
                            let is_silent_udp_idle = proto == TransportProto::Udp
                                && failure.is_none()
                                && down_bytes == 0
                                && rtt_ms.is_none();
                            let sample = if failure.is_none() && !is_silent_udp_idle {
                                let lat = rtt_ms.unwrap_or(10).max(1);
                                let approx_kbps = if down_bytes > 0 {
                                    ((down_bytes * 8) / u64::from(lat)).clamp(64, 500_000) as u32
                                } else {
                                    1000
                                };
                                Some(RouteSample {
                                    success: true,
                                    latency_ms: lat,
                                    jitter_ms: jitter_ms.unwrap_or(lat / 10),
                                    throughput_kbps: approx_kbps,
                                })
                            } else {
                                None
                            };
                            let (_, new_health_opt) = state.route_engine.record_outcome_with_health(&RouteOutcome {
                                node_id: &node_id,
                                session_id,
                                net_gen,
                                policy_ver,
                                proto,
                                family,
                                quality,
                                sample,
                                failure,
                                now_ms: now,
                            });
                            if let Some(new_health) = new_health_opt {
                                state.emit_event(EngineEventKind::NodeHealthChanged {
                                    node_id,
                                    health: new_health,
                                    failure_class: failure,
                                });
                            }
                        }
                    }
                    TelemetryMsg::ServiceBoundaryStallSuspected {
                        epoch,
                        service_category,
                        strategy_name,
                    } => {
                        if epoch != (state.network.generation, state.policy_version) {
                            continue;
                        }
                        let entry = state
                            .service_health
                            .entry(service_category.to_string())
                            .or_default();
                        entry.suspected_boundary_stall_count =
                            entry.suspected_boundary_stall_count.saturating_add(1);
                        if let Some(sn) = strategy_name {
                            entry.last_failed_strategy = Some(sn);
                        }
                        let now = state.clock.now_ms();
                        let last_emit = state.last_health_event_ms.get(service_category).copied();
                        let throttle_ok =
                            last_emit.is_none_or(|prev| now.saturating_sub(prev) >= 5_000);
                        if throttle_ok && !service_category.ends_with(".voice") {
                            state
                                .last_health_event_ms
                                .insert(service_category.to_string(), now);
                            state.emit_event(EngineEventKind::ServiceHealthChanged);
                        }
                    }
                    TelemetryMsg::ServiceHealthUpdate {
                        epoch,
                        service_category,
                        strategy_name,
                        failed_explicit_strategy,
                        down_bytes,
                        midstream_stall,
                        used_fallback,
                        failure,
                    } => {
                        if epoch!=(state.network.generation,state.policy_version){continue;}
                        let previous = state.service_health.get(service_category)
                            .map_or(0, |h| h.consecutive_failures);
                        let failure_present = failure.is_some();
                        apply_service_health_update(
                            &mut state.service_health,
                            ServiceHealthUpdateInput {
                                service_category,
                                strategy_name,
                                failed_explicit_strategy,
                                down_bytes,
                                midstream_stall,
                                used_fallback,
                                failure,
                            },
                        );
                        // Notify on recovery immediately (both transfers for 2-transfer confirmation),
                        // and throttle threshold/stall/reserve signals per role (skip .voice for TLS triggers).
                        let now = state.clock.now_ms();
                        let last_emit = state.last_health_event_ms.get(service_category).copied();
                        let is_voice_role = service_category.ends_with(".voice");
                        if !is_voice_role {
                            let is_clean_ok = !failure_present
                                && !midstream_stall
                                && !used_fallback
                                && down_bytes > 0;
                            let base_emit = state.service_health.get(service_category).is_some_and(|h| {
                                should_emit_service_health_event(ServiceHealthEmitCheck {
                                    previous_consecutive: previous,
                                    current: h,
                                    midstream_stall,
                                    used_fallback,
                                    down_bytes,
                                    failure_present,
                                    last_emit_ms: last_emit,
                                    now_ms: now,
                                })
                            });
                            let recovery_emit = is_clean_ok
                                && state
                                    .recovery_events_remaining
                                    .get(service_category)
                                    .is_some_and(|&rem| rem > 0);
                            if base_emit && (failure_present || midstream_stall) {
                                state
                                    .recovery_events_remaining
                                    .insert(service_category.to_string(), 2);
                            } else if recovery_emit {
                                if let Some(rem) =
                                    state.recovery_events_remaining.get_mut(service_category)
                                {
                                    *rem = rem.saturating_sub(1);
                                    if *rem == 0 {
                                        state.recovery_events_remaining.remove(service_category);
                                    }
                                }
                            }
                            if base_emit || recovery_emit {
                                state
                                    .last_health_event_ms
                                    .insert(service_category.to_string(), now);
                                state.emit_event(EngineEventKind::ServiceHealthChanged);
                            }
                        }
                    }
                    TelemetryMsg::UdpNatClosed { key, nat_id } => {
                        if state.udp_nat.get(&key).is_some_and(|e| e.nat_id == nat_id) {
                            state.udp_nat.remove(&key);
                        }
                    }
                    TelemetryMsg::WgDecapsulatedPacket { node_id, mut packet } => {
                        let Some(parsed) = parse_ip_packet(&packet) else {
                            continue;
                        };
                        let now = state.clock.now_ms();
                        let allowed_src_and_dst = state.wg_tunnels.get(&node_id).is_some_and(|wg| {
                            is_ip_in_cidrs(parsed.src_ip, &wg.allowed_ips)
                                && wg.local_ip_for(parsed.dst_ip) == Some(parsed.dst_ip)
                        });
                        if !allowed_src_and_dst {
                            continue;
                        }

                        if parsed.proto == L4Proto::Udp && parsed.src_port == 53 {
                            let Some(rewritten) = rewrite_wg_dns_reply_packet(
                                &state.wg_dns_nat,
                                &node_id,
                                now,
                                &parsed,
                                &packet,
                            ) else {
                                continue;
                            };
                            let dns_payload = &packet[parsed.payload_offset..parsed.total_len];
                            if let Some((_, qname, _)) = parse_dns_question(dns_payload) {
                                if state.profile.lan_policy == LanPolicy::Block
                                    && has_dns_rebinding_answer(dns_payload, &qname)
                                {
                                    continue;
                                }
                                state.domain_ip_cache.insert_answers(&qname, dns_payload, now);
                            }
                            packet = rewritten;
                        } else if let Some(wg) = state.wg_tunnels.get(&node_id) {
                            if wg.local_ip_for(parsed.dst_ip) != Some(parsed.dst_ip) {
                                continue;
                            }
                            let _default_client_ip = wg.default_tun_ip_for(parsed.dst_ip);
                            let rev_key = parsed.flow_key().map(|fk| FlowKey {
                                proto: fk.proto,
                                src_ip: wg.default_tun_ip_for(fk.dst_ip),
                                src_port: fk.dst_port,
                                dst_ip: fk.src_ip,
                                dst_port: fk.src_port,
                            });
                            let matched_key = rev_key.and_then(|rk| {
                                state
                                    .wg_flows
                                    .iter()
                                    .find(|(fk, meta)| {
                                        meta.node_id == node_id
                                            && fk.proto == rk.proto
                                            && (fk.dst_ip == rk.dst_ip
                                                || meta.orig_dst_ip.is_some_and(|orig| {
                                                    state.wg_dns_target_for_sink(orig)
                                                        == Some(rk.dst_ip)
                                                }))
                                            && fk.dst_port == rk.dst_port
                                            && fk.src_port == rk.src_port
                                    })
                                    .map(|(fk, _)| fk.clone())
                            });
                            let matched_meta = matched_key.and_then(|mk| {
                                state.wg_flows.get_mut(&mk).map(|m| {
                                    m.last_active_ms = now;
                                    (m.tun_client_ip, m.orig_dst_ip)
                                })
                            });
                            let Some((target_client_ip, orig_src_opt)) = matched_meta else {
                                // Drop unsolicited inbound packets from the WireGuard peer.
                                continue;
                            };
                            let orig_src_ip = orig_src_opt.filter(|&orig| orig != parsed.src_ip);

                            if (target_client_ip != parsed.dst_ip || orig_src_ip.is_some())
                                && !rewrite_packet_ip(
                                    &mut packet,
                                    orig_src_ip,
                                    (target_client_ip != parsed.dst_ip)
                                        .then_some(target_client_ip),
                                )
                            {
                                continue;
                            }
                        }
                        let pkt_len = packet.len() as u64;
                        if state.try_send_tun_out(packet) {
                            state.total_down_bytes = state.total_down_bytes.saturating_add(pkt_len);
                            state.tunnel_down_bytes = state.tunnel_down_bytes.saturating_add(pkt_len);
                        }
                    }
                    TelemetryMsg::WgTunnelFailure {
                        node_id,
                        session_id,
                        net_gen,
                        tunnel_id,
                        failure,
                        fatal,
                    } => {
                        let is_current = session_id == state.session_id
                            && net_gen == state.network.generation
                            && state
                                .wg_tunnels
                                .get(&node_id)
                                .is_some_and(|e| e.tunnel_id == tunnel_id);
                        if !is_current {
                            continue;
                        }
                        let now = state.clock.now_ms();
                        let (_, new_health_opt) = state.route_engine.record_outcome_with_health(&RouteOutcome {
                            node_id: &node_id,
                            session_id,
                            net_gen,
                            policy_ver: state.policy_version,
                            proto: TransportProto::Udp,
                            family: IpFamily::V4,
                            quality: QualityProfile::Default,
                            sample: None,
                            failure: Some(failure),
                            now_ms: now,
                        });
                        if let Some(new_health) = new_health_opt {
                            state.emit_event(EngineEventKind::NodeHealthChanged {
                                node_id: node_id.clone(),
                                health: new_health,
                                failure_class: Some(failure),
                            });
                        }
                        if fatal {
                            if state.power_state.is_sleeping() {
                                if let Some(entry) = state.wg_tunnels.get_mut(&node_id) {
                                    entry.needs_rehandshake_on_wake = true;
                                }
                            } else {
                                if let Some(entry) = state.wg_tunnels.remove(&node_id) {
                                    entry.shutdown();
                                }
                                state.wg_flows.retain(|_, meta| meta.node_id != node_id);
                            }
                        }
                    }
                }
            }
            _ = netstack_wake.notified(), if state.netstack.active_flow_count() > 0 => {
                let now = state.clock.now_ms();
                let out = state.netstack.process_packet(None, now);
                for p in out {
                    state.try_send_tun_out(p);
                }
                state.cleanup_finished_tcp_meta();
            }
            _ = &mut stack_sleep, if stack_armed => {
                let now = state.clock.now_ms();
                let out = state.netstack.process_packet(None, now);
                for p in out {
                    state.try_send_tun_out(p);
                }
                state.cleanup_finished_tcp_meta();
            }
            _ = &mut wg_sleep, if wg_armed => {
                next_wg_deadline = None;
                let now = state.clock.now_ms();
                if let CaptivePortalPolicy::TemporaryBypass { expires_at_ms } = state.profile.captive_portal_policy {
                    if now >= expires_at_ms {
                        let tcp_meta = &state.tcp_flow_meta;
                        let abort_pkts = state.netstack.abort_flows_by_node(|k, _| {
                            tcp_meta.get(k).is_some_and(|m| m.is_bypass)
                        }, now);
                        for p in abort_pkts {
                            state.try_send_tun_out(p);
                        }
                        state.cleanup_finished_tcp_meta();
                        state.wg_flows.retain(|_, m| !m.is_bypass);
                        state.udp_nat.retain(|_, u| {
                            if u.is_bypass {
                                u.task.abort();
                                false
                            } else {
                                true
                            }
                        });
                    }
                }
                state.evict_stale_wg_flows(now);

                let sid = state.session_id;
                let ngen = state.network.generation;
                let sleeping = state.power_state.is_sleeping();
                let pending_wg: Vec<_> = state
                    .wg_tunnels
                    .iter()
                    .map(|(nid, entry)| (nid.clone(), entry.tunnel_id, Arc::clone(&entry.tunnel)))
                    .collect();
                for (node_id, tunnel_id, wg_tun) in pending_wg {
                    if let Err(err) = wg_tun.tick_timers().await {
                        if sleeping
                            && matches!(err, TransportError::Protocol(_) | TransportError::Io(_))
                        {
                            if let Some(entry) = state.wg_tunnels.get_mut(&node_id) {
                                entry.needs_rehandshake_on_wake = true;
                            }
                        } else {
                            let fatal =
                                matches!(err, TransportError::Protocol(_) | TransportError::Io(_));
                            let _ = state
                                .telemetry_tx
                                .try_send(TelemetryMsg::WgTunnelFailure {
                                    node_id,
                                    session_id: sid,
                                    net_gen: ngen,
                                    tunnel_id,
                                    failure: err.failure_class(),
                                    fatal,
                                });
                        }
                    }
                }
            }
        }
    }

    if !explicit_stop {
        state.emit_event(EngineEventKind::Stopped);
    }
    drop(state);
    let _ = writer_task.await;
    if let Ok(t) = Arc::try_unwrap(tun) {
        t.close();
    }
    if let Some(reply) = stop_reply {
        let _ = reply.send(());
    }
}
