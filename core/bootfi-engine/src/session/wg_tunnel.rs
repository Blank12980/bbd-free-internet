use crate::ip_parse::{is_ip_in_cidrs, try_build_ipv4_udp_packet, try_build_ipv6_udp_packet};
use bootfi_model::{
    is_private_or_lan_ip, AppOwner, DecisionReason, DnsConfig, DnsFallbackMode, FailureClass,
    IpFamily, LanPolicy, NodeConfig, NodeKind,
};
use bootfi_transport::{
    build_dns_error_response, build_dns_nodata_response, parse_dns_question, DnsCacheKey,
    TransportError, WireGuardTunnel,
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;

use super::caches::*;
use super::dns_plan::*;
use super::health_and_policy::*;
use super::state::*;
use super::types::*;

impl SessionState {
    pub(super) async fn ensure_wg_tunnel(
        &mut self,
        node: &NodeConfig,
    ) -> Result<(), DecisionReason> {
        if self.wg_tunnels.contains_key(&node.id) {
            return Ok(());
        }
        let Some(wg_cfg) = node_as_wg_config(&node.kind) else {
            return Err(DecisionReason::MandatoryNodeUnavailable);
        };
        let endpoint = resolve_host_port(
            &wg_cfg.endpoint_host,
            wg_cfg.endpoint_port,
            ResolveHostOpts {
                allow_ipv6: self.network.has_ipv6,
                prefer_ipv4: false,
                allow_os_fallback: allow_os_dns_fallback(&self.profile),
                allow_private_literal: true,
            },
            self.connect_timeout,
            self.protector.as_ref(),
        )
        .await
        .ok_or(DecisionReason::MandatoryNodeUnavailable)?;

        let tunnel =
            WireGuardTunnel::new(&wg_cfg, &self.secrets, endpoint, self.protector.as_ref())
                .map_err(|_| DecisionReason::MandatoryNodeUnavailable)?;

        let tun_arc = Arc::new(tunnel);
        let _ = tun_arc.send_handshake_initiation().await;

        let (wg_tx, mut wg_rx) = mpsc::channel::<Vec<u8>>(512);
        let tun_tx_arc = Arc::clone(&tun_arc);
        let tx_tel_tx = self.telemetry_tx.clone();
        let nid_tx = node.id.clone();
        let sid = self.session_id;
        let ngen = self.network.generation;
        let tunnel_id = self.next_wg_tunnel_id;
        self.next_wg_tunnel_id = self.next_wg_tunnel_id.wrapping_add(1);
        let tx_task = tokio::spawn(async move {
            while let Some(ip_pkt) = wg_rx.recv().await {
                if let Err(err) = tun_tx_arc.send_ip_packet(&ip_pkt).await {
                    let fatal = matches!(
                        err,
                        TransportError::Io(_) | TransportError::ProtectFailed(_)
                    );
                    let _ = tx_tel_tx
                        .send(TelemetryMsg::WgTunnelFailure {
                            node_id: nid_tx.clone(),
                            session_id: sid,
                            net_gen: ngen,
                            tunnel_id,
                            failure: err.failure_class(),
                            fatal,
                        })
                        .await;
                    if fatal {
                        break;
                    }
                }
            }
        });

        let tun_rx = Arc::clone(&tun_arc);
        let tx_tel = self.telemetry_tx.clone();
        let nid_rx = node.id.clone();
        let rx_task = tokio::spawn(async move {
            let cap = tun_rx.recommended_rx_buf_len();
            let mut rx_buf = vec![0u8; cap];
            let mut out_buf = vec![0u8; cap];
            let mut consecutive_proto_errs = 0u32;
            loop {
                match tun_rx
                    .recv_and_decapsulate_into(&mut rx_buf, &mut out_buf, Duration::from_secs(30))
                    .await
                {
                    Ok(Some(ip_pkt)) => {
                        consecutive_proto_errs = 0;
                        if tx_tel
                            .send(TelemetryMsg::WgDecapsulatedPacket {
                                node_id: nid_rx.clone(),
                                packet: ip_pkt,
                            })
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    Ok(None) => {
                        consecutive_proto_errs = 0;
                    }
                    Err(TransportError::Timeout(_)) => {
                        consecutive_proto_errs = 0;
                    }
                    Err(TransportError::Protocol(_)) => {
                        consecutive_proto_errs = consecutive_proto_errs.saturating_add(1);
                        if consecutive_proto_errs >= 8 {
                            let _ = tx_tel
                                .send(TelemetryMsg::WgTunnelFailure {
                                    node_id: nid_rx.clone(),
                                    session_id: sid,
                                    net_gen: ngen,
                                    tunnel_id,
                                    failure: FailureClass::NodeUnavailable,
                                    fatal: true,
                                })
                                .await;
                            break;
                        }
                    }
                    Err(err) => {
                        let _ = tx_tel
                            .send(TelemetryMsg::WgTunnelFailure {
                                node_id: nid_rx.clone(),
                                session_id: sid,
                                net_gen: ngen,
                                tunnel_id,
                                failure: err.failure_class(),
                                fatal: true,
                            })
                            .await;
                        break;
                    }
                }
            }
        });

        self.wg_tunnels.insert(
            node.id.clone(),
            ActiveWgEntry {
                tunnel_id,
                tunnel: tun_arc,
                tx: wg_tx,
                tx_task,
                rx_task,
                local_ipv4: wg_cfg.local_ipv4.as_deref().and_then(parse_cidr_ip),
                local_ipv6: wg_cfg.local_ipv6.as_deref().and_then(parse_cidr_ip),
                allowed_ips: wg_cfg.allowed_ips.clone(),
                default_tun_v4: self.tun_client_ipv4,
                default_tun_v6: IpAddr::V6(Ipv6Addr::new(0xfd00, 0xb007, 0, 0, 0, 0, 0, 1)),
                needs_rehandshake_on_wake: false,
            },
        );
        Ok(())
    }

    pub(super) async fn spawn_udp_dns_handler(
        &mut self,
        node: NodeConfig,
        owner: AppOwner,
        client_src: SocketAddr,
        dns_dst: SocketAddr,
        query: Vec<u8>,
        now_ms: u64,
    ) {
        let Some((qid, qname, qtype)) = parse_dns_question(&query) else {
            return;
        };
        let (eff_node, dns_plan) =
            self.resolve_dns_plan_for_owner(&owner, &qname, dns_dst.ip(), &node);
        let (eff_dns_cfg, cache_node_tag) = match &dns_plan {
            DnsOverridePlan::None => (self.profile.dns.clone(), eff_node.id.clone()),
            DnsOverridePlan::ExplicitDns(cfg) => {
                (cfg.as_ref().clone(), format!("ovr:{}", eff_node.id))
            }
        };
        let dns_fp = eff_dns_cfg.config_fingerprint();
        let cache_key = DnsCacheKey::for_node_and_dns(
            self.network.generation,
            self.policy_version,
            &cache_node_tag,
            dns_fp,
            &qname,
            qtype,
        );
        let mut is_bg_refresh = false;
        let mut refresh_cache_key_guard: Option<DnsCacheKey> = None;
        if let Some((mut cached, is_stale)) = self.dns_cache.get_with_stale(
            &cache_key,
            now_ms,
            qid,
            bootfi_transport::DEFAULT_DNS_STALE_TTL_MS,
        ) {
            if let Some(order) = find_preferred_addresses(&self.profile, &eff_node, &qname) {
                let _ = bootfi_transport::order_verified_answers(&mut cached, &qname, order);
            }
            self.domain_ip_cache.insert_answers(&qname, &cached, now_ms);
            self.send_udp_reply_to_tun(dns_dst, client_src, &cached);
            if !is_stale || node_as_wg_config(&eff_node.kind).is_some() {
                return;
            }
            if !self.dns_inflight_refresh.lock().insert(cache_key.clone()) {
                return;
            }
            is_bg_refresh = true;
            refresh_cache_key_guard = Some(cache_key.clone());
        }
        let prefer_v4 = matches!(&eff_node.kind, NodeKind::LocalCompat(c) if c.prefer_ipv4)
            || (matches!(eff_node.kind, NodeKind::Direct)
                && self.profile.nodes.iter().any(|n| {
                    n.enabled && matches!(&n.kind, NodeKind::LocalCompat(c) if c.prefer_ipv4)
                }));
        if prefer_v4 && qtype == 28 && self.network.has_ipv4 {
            if let Some(nodata) = build_dns_nodata_response(&query) {
                self.send_udp_reply_to_tun(dns_dst, client_src, &nodata);
                return;
            }
        }

        // WireGuard DNS traverses inside the encrypted WireGuard tunnel directly.
        if node_as_wg_config(&eff_node.kind).is_some() {
            if self.ensure_wg_tunnel(&eff_node).await.is_err() {
                if let Some(err_pkt) = build_dns_error_response(&query, 2) {
                    self.send_udp_reply_to_tun(dns_dst, client_src, &err_pkt);
                }
                return;
            }
            let target_dns = self
                .wg_dns_server
                .filter(|sa| IpFamily::from_ip(sa.ip()) == IpFamily::from_ip(client_src.ip()))
                .or_else(|| {
                    self.wg_dns_target_for_sink(dns_dst.ip())
                        .map(|ip| SocketAddr::new(ip, 53))
                })
                .unwrap_or_else(|| {
                    if !self.is_tun_dns_ip(dns_dst.ip())
                        && !is_private_or_lan_ip(dns_dst.ip())
                        && IpFamily::from_ip(dns_dst.ip()) == IpFamily::from_ip(client_src.ip())
                    {
                        dns_dst
                    } else if client_src.is_ipv6() {
                        SocketAddr::new(
                            IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
                            53,
                        )
                    } else {
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53)
                    }
                });
            let Some(wg) = self.wg_tunnels.get(&eff_node.id) else {
                return;
            };
            if !is_ip_in_cidrs(target_dns.ip(), &wg.allowed_ips) {
                if let Some(err_pkt) = build_dns_error_response(&query, 5) {
                    self.send_udp_reply_to_tun(dns_dst, client_src, &err_pkt);
                }
                return;
            }
            let Some(wg_src_ip) = wg.local_ip_for(client_src.ip()) else {
                if let Some(err_pkt) = build_dns_error_response(&query, 5) {
                    self.send_udp_reply_to_tun(dns_dst, client_src, &err_pkt);
                }
                return;
            };
            {
                let mut nat = self.wg_dns_nat.lock();
                nat.retain(|_, v| now_ms.saturating_sub(v.created_ms) < WG_DNS_NAT_TTL_MS);
                if nat.len() >= WG_DNS_NAT_MAX_ENTRIES {
                    if let Some(oldest) = nat
                        .iter()
                        .min_by_key(|(_, v)| v.created_ms)
                        .map(|(k, _)| k.clone())
                    {
                        nat.remove(&oldest);
                    }
                }
                nat.insert(
                    (eff_node.id.clone(), wg_src_ip, client_src.port()),
                    WgDnsNatEntry {
                        node_id: eff_node.id.clone(),
                        target_dns_ip: target_dns.ip(),
                        orig_dns_ip: dns_dst.ip(),
                        orig_dns_port: dns_dst.port(),
                        orig_client_ip: client_src.ip(),
                        created_ms: now_ms,
                    },
                );
            }
            let wg_src = SocketAddr::new(wg_src_ip, client_src.port());
            let Some(raw_pkt) = (match (wg_src, target_dns) {
                (SocketAddr::V4(s), SocketAddr::V4(d)) => try_build_ipv4_udp_packet(s, d, &query),
                (SocketAddr::V6(s), SocketAddr::V6(d)) => try_build_ipv6_udp_packet(s, d, &query),
                _ => None,
            }) else {
                return;
            };
            let send_res = wg.tx.try_send(raw_pkt);
            self.record_queue_drop(send_res);
            return;
        }

        let protector = Arc::clone(&self.protector);
        let fallback_dns = self.active_direct_dns(client_src.ip());
        let secrets = self.secrets.clone();
        let timeout = self.connect_timeout;
        let extra_roots = self.tls_extra_roots_pem.clone();
        let cache = Arc::clone(&self.dns_cache);
        let inflight_refresh = Arc::clone(&self.dns_inflight_refresh);
        let doh_cache = Arc::clone(&self.doh_cache);
        let doh_pool = Arc::clone(&self.doh_pool);
        let domain_ip_cache = Arc::clone(&self.domain_ip_cache);
        let dns_status = Arc::clone(&self.dns_status);
        let dns_failed_flows = Arc::clone(&self.dns_failed_flows);
        let live_epoch = Arc::clone(&self.live_context_epoch);
        let expected_epoch = self.live_context_epoch.load(Ordering::Acquire);
        let net_gen = self.network.generation;
        let policy_ver = self.policy_version;
        let tun_out = self.tun_out_tx.clone();
        let block_rebinding = self.profile.lan_policy == LanPolicy::Block;

        let profile_for_dns = Arc::clone(&self.profile);
        let pool_caches = Arc::clone(&self.proxy_pool_caches);
        let plugin_registry = Arc::clone(&self.plugin_registry);
        let plugin_attachments = self.profile.plugins.clone();
        let owner_pkg_for_dns = match &owner {
            AppOwner::Known { package_name, .. } => Some(package_name.clone()),
            _ => None,
        };
        let net_transport_for_dns = format!("{:?}", self.network.transport);
        let clock = Arc::clone(&self.clock);
        while self.dns_tasks.try_join_next().is_some() {}
        if self.dns_tasks.len() >= self.max_flows {
            self.record_block_event("dns", DecisionReason::ResourceLimitExceeded, &[]);
            return;
        }
        self.dns_tasks.spawn(async move {
            struct RefreshGuard {
                set: Arc<parking_lot::Mutex<std::collections::HashSet<DnsCacheKey>>>,
                key: Option<DnsCacheKey>,
            }
            impl Drop for RefreshGuard {
                fn drop(&mut self) {
                    if let Some(k) = self.key.take() {
                        self.set.lock().remove(&k);
                    }
                }
            }
            let _refresh_guard = RefreshGuard {
                set: inflight_refresh,
                key: refresh_cache_key_guard,
            };
            let mut eff_dns_cfg = eff_dns_cfg;
            let is_strict_dns = is_strict_dns_config(&eff_dns_cfg);
            let pre_res = crate::plugin_hooks::run_plugin_dns_resolve(
                &plugin_registry,
                crate::plugin_hooks::PluginDnsResolveInput {
                    attachments: &plugin_attachments,
                    query: &query,
                    qname: &qname,
                    qtype,
                    app_package: owner_pkg_for_dns,
                    network_transport: Some(net_transport_for_dns),
                    block_rebinding,
                    is_strict_dns,
                },
            )
            .await;
            let (reply_bytes, failed_outcome) = match pre_res {
                crate::plugin_hooks::PluginDnsPreResult::ReplyBytes(bytes) => {
                    if live_epoch.load(Ordering::Acquire) == expected_epoch {
                        domain_ip_cache.insert_answers(&qname, &bytes, clock.now_ms());
                    }
                    (bytes, false)
                }
                crate::plugin_hooks::PluginDnsPreResult::RewriteDohUrl(doh_url) => {
                    eff_dns_cfg = DnsConfig::DoH {
                        url: doh_url,
                        bootstrap_ips: Vec::new(),
                        fallback_mode: DnsFallbackMode::Strict,
                        backup_doh: Vec::new(),
                        allow_plain_udp_fallback: false,
                    };
                    let mut outcome = resolve_dns_for_plan(
                        &dns_plan,
                        NodeDnsResolveArgs {
                            node: &eff_node,
                            dns_cfg: &eff_dns_cfg,
                            query: &query,
                            fallback_dns,
                            secrets: &secrets,
                            timeout,
                            extra_roots: &extra_roots,
                            net_gen,
                            policy_ver,
                            doh_cache: doh_cache.as_ref(),
                            doh_pool: Some(&doh_pool),
                            pool_caches: &pool_caches,
                            plugin_registry: &plugin_registry,
                            live_epoch: &live_epoch,
                            expected_epoch,
                            allow_ipv6: profile_for_dns.allow_ipv6,
                            protector: Arc::clone(&protector),
                        },
                    )
                    .await;
                    if let Ok(raw) = outcome.result {
                        let filtered = crate::plugin_hooks::run_plugin_dns_filter(
                            &plugin_registry,
                            &plugin_attachments,
                            &query,
                            &qname,
                            qtype,
                            raw,
                            block_rebinding,
                        )
                        .await;
                        outcome.result = Ok(filtered);
                    }
                    prioritize_dns_response_with_profile(
                        &profile_for_dns,
                        &eff_node,
                        &qname,
                        &mut outcome,
                    );
                    let fin_now_ms = clock.now_ms();
                    finalize_dns_reply(FinalizeDnsReplyArgs {
                        query: &query,
                        qname: &qname,
                        outcome,
                        cache_key,
                        cache: cache.as_ref(),
                        domain_ip_cache: domain_ip_cache.as_ref(),
                        status_slot: dns_status.as_ref(),
                        live_epoch: &live_epoch,
                        expected_epoch,
                        policy_version: policy_ver,
                        block_rebinding,
                        now_ms: fin_now_ms,
                    })
                }
                crate::plugin_hooks::PluginDnsPreResult::Pass => {
                    let mut outcome = resolve_dns_for_plan(
                        &dns_plan,
                        NodeDnsResolveArgs {
                            node: &eff_node,
                            dns_cfg: &eff_dns_cfg,
                            query: &query,
                            fallback_dns,
                            secrets: &secrets,
                            timeout,
                            extra_roots: &extra_roots,
                            net_gen,
                            policy_ver,
                            doh_cache: doh_cache.as_ref(),
                            doh_pool: Some(&doh_pool),
                            pool_caches: &pool_caches,
                            plugin_registry: &plugin_registry,
                            live_epoch: &live_epoch,
                            expected_epoch,
                            allow_ipv6: profile_for_dns.allow_ipv6,
                            protector: Arc::clone(&protector),
                        },
                    )
                    .await;
                    if let Ok(raw) = outcome.result {
                        let filtered = crate::plugin_hooks::run_plugin_dns_filter(
                            &plugin_registry,
                            &plugin_attachments,
                            &query,
                            &qname,
                            qtype,
                            raw,
                            block_rebinding,
                        )
                        .await;
                        outcome.result = Ok(filtered);
                    }
                    prioritize_dns_response_with_profile(
                        &profile_for_dns,
                        &eff_node,
                        &qname,
                        &mut outcome,
                    );
                    let fin_now_ms = clock.now_ms();
                    finalize_dns_reply(FinalizeDnsReplyArgs {
                        query: &query,
                        qname: &qname,
                        outcome,
                        cache_key,
                        cache: cache.as_ref(),
                        domain_ip_cache: domain_ip_cache.as_ref(),
                        status_slot: dns_status.as_ref(),
                        live_epoch: &live_epoch,
                        expected_epoch,
                        policy_version: policy_ver,
                        block_rebinding,
                        now_ms: fin_now_ms,
                    })
                }
            };
            if is_bg_refresh {
                return;
            }
            if live_epoch.load(Ordering::Acquire) == expected_epoch && failed_outcome {
                dns_failed_flows.fetch_add(1, Ordering::Relaxed);
            }
            if reply_bytes.is_empty() {
                return;
            }
            let Some(pkt) = (match (dns_dst, client_src) {
                (SocketAddr::V4(s), SocketAddr::V4(d)) => {
                    try_build_ipv4_udp_packet(s, d, &reply_bytes)
                }
                (SocketAddr::V6(s), SocketAddr::V6(d)) => {
                    try_build_ipv6_udp_packet(s, d, &reply_bytes)
                }
                _ => None,
            }) else {
                return;
            };
            let _ = tun_out.send(pkt).await;
        });
    }

    pub(super) fn spawn_tcp_dns_bridge(
        &self,
        node: NodeConfig,
        owner: AppOwner,
        dns_dst: SocketAddr,
        mut to_upstream_rx: mpsc::Receiver<Vec<u8>>,
        from_upstream_tx: mpsc::Sender<Vec<u8>>,
    ) {
        let protector = Arc::clone(&self.protector);
        let profile = Arc::clone(&self.profile);
        let fallback_dns = self.active_direct_dns(dns_dst.ip());
        let secrets = self.secrets.clone();
        let timeout = self.connect_timeout;
        let extra_roots = self.tls_extra_roots_pem.clone();
        let cache = Arc::clone(&self.dns_cache);
        let doh_cache = Arc::clone(&self.doh_cache);
        let doh_pool = Arc::clone(&self.doh_pool);
        let domain_ip_cache = Arc::clone(&self.domain_ip_cache);
        let dns_status = Arc::clone(&self.dns_status);
        let dns_failed_flows = Arc::clone(&self.dns_failed_flows);
        let clock = Arc::clone(&self.clock);
        let live_epoch = Arc::clone(&self.live_context_epoch);
        let expected_epoch = self.live_context_epoch.load(Ordering::Acquire);
        let net_gen = self.network.generation;
        let policy_ver = self.policy_version;
        let block_rebinding = profile.lan_policy == LanPolicy::Block;
        let netstack_wake = Arc::clone(&self.netstack_wake);
        let has_ipv4 = self.network.has_ipv4;
        let pool_caches = Arc::clone(&self.proxy_pool_caches);
        let plugin_registry = Arc::clone(&self.plugin_registry);
        let plugin_attachments = self.profile.plugins.clone();
        let owner_pkg_for_dns = match &owner {
            AppOwner::Known { package_name, .. } => Some(package_name.clone()),
            _ => None,
        };
        let net_transport_for_dns = format!("{:?}", self.network.transport);

        tokio::spawn(async move {
            let mut buf = Vec::with_capacity(512);
            'outer: loop {
                let Ok(Some(chunk)) = tokio::time::timeout(timeout, to_upstream_rx.recv()).await
                else {
                    break;
                };
                if chunk.is_empty() {
                    break;
                }
                buf.extend_from_slice(&chunk);
                while buf.len() >= 2 {
                    let msg_len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
                    if buf.len() < 2 + msg_len {
                        break;
                    }
                    let query: Vec<u8> = buf.drain(..2 + msg_len).skip(2).collect();
                    let Some((qid, qname, qtype)) = parse_dns_question(&query) else {
                        break 'outer;
                    };
                    let (mut eff_node, dns_plan) = resolve_dns_plan_for_owner_parts(
                        &profile,
                        &owner,
                        &qname,
                        dns_dst.ip(),
                        &node,
                    );
                    let (eff_dns_cfg, cache_tag) = match &dns_plan {
                        DnsOverridePlan::None => (profile.dns.clone(), eff_node.id.clone()),
                        DnsOverridePlan::ExplicitDns(cfg) => {
                            (cfg.as_ref().clone(), format!("ovr:{}", eff_node.id))
                        }
                    };
                    if node_as_wg_config(&eff_node.kind).is_some()
                        && matches!(eff_dns_cfg, DnsConfig::DoH { .. } | DnsConfig::DoT { .. })
                    {
                        eff_node = node.clone();
                    }
                    let key = DnsCacheKey::for_node_and_dns(
                        net_gen,
                        policy_ver,
                        &cache_tag,
                        eff_dns_cfg.config_fingerprint(),
                        &qname,
                        qtype,
                    );
                    let query_now_ms = clock.now_ms();
                    let reply = if let Some(mut hit) = cache.get(&key, query_now_ms, qid) {
                        if let Some(order) = find_preferred_addresses(&profile, &eff_node, &qname) {
                            let _ = bootfi_transport::order_verified_answers(&mut hit, &qname, order);
                        }
                        domain_ip_cache.insert_answers(&qname, &hit, query_now_ms);
                        hit
                    } else if has_ipv4
                        && qtype == 28
                        && (matches!(&eff_node.kind, NodeKind::LocalCompat(c) if c.prefer_ipv4)
                            || (matches!(eff_node.kind, NodeKind::Direct)
                                && profile.nodes.iter().any(|n| {
                                    n.enabled
                                        && matches!(&n.kind, NodeKind::LocalCompat(c) if c.prefer_ipv4)
                                })))
                        && build_dns_nodata_response(&query).is_some()
                    {
                        build_dns_nodata_response(&query).unwrap_or_default()
                    } else {
                        let is_strict_dns = is_strict_dns_config(&eff_dns_cfg);
                        let pre_res = crate::plugin_hooks::run_plugin_dns_resolve(
                            &plugin_registry,
                            crate::plugin_hooks::PluginDnsResolveInput {
                                attachments: &plugin_attachments,
                                query: &query,
                                qname: &qname,
                                qtype,
                                app_package: owner_pkg_for_dns.clone(),
                                network_transport: Some(net_transport_for_dns.clone()),
                                block_rebinding,
                                is_strict_dns,
                            },
                        )
                        .await;
                        match pre_res {
                            crate::plugin_hooks::PluginDnsPreResult::ReplyBytes(bytes) => {
                                if live_epoch.load(Ordering::Acquire) == expected_epoch {
                                    domain_ip_cache.insert_answers(&qname, &bytes, clock.now_ms());
                                }
                                bytes
                            }
                            other => {
                                let eff_dns_cfg = match other {
                                    crate::plugin_hooks::PluginDnsPreResult::RewriteDohUrl(u) => {
                                        DnsConfig::DoH {
                                            url: u,
                                            bootstrap_ips: Vec::new(),
                                            fallback_mode: DnsFallbackMode::Strict,
                                            backup_doh: Vec::new(),
                                            allow_plain_udp_fallback: false,
                                        }
                                    }
                                    _ => eff_dns_cfg,
                                };
                                let mut outcome = resolve_dns_for_plan(
                                    &dns_plan,
                                    NodeDnsResolveArgs {
                                        node: &eff_node,
                                        dns_cfg: &eff_dns_cfg,
                                        query: &query,
                                        fallback_dns,
                                        secrets: &secrets,
                                        timeout,
                                        extra_roots: &extra_roots,
                                        net_gen,
                                        policy_ver,
                                        doh_cache: doh_cache.as_ref(),
                                        doh_pool: Some(&doh_pool),
                                        pool_caches: &pool_caches,
                                        plugin_registry: &plugin_registry,
                                        live_epoch: &live_epoch,
                                        expected_epoch,
                                        allow_ipv6: profile.allow_ipv6,
                                        protector: Arc::clone(&protector),
                                    },
                                )
                                .await;
                                if let Ok(raw) = outcome.result {
                                    let filtered = crate::plugin_hooks::run_plugin_dns_filter(
                                        &plugin_registry,
                                        &plugin_attachments,
                                        &query,
                                        &qname,
                                        qtype,
                                        raw,
                                        block_rebinding,
                                    )
                                    .await;
                                    outcome.result = Ok(filtered);
                                }
                                prioritize_dns_response_with_profile(
                                    &profile,
                                    &eff_node,
                                    &qname,
                                    &mut outcome,
                                );
                                let fin_now_ms = clock.now_ms();
                                let (reply_bytes, failed_outcome) =
                                    finalize_dns_reply(FinalizeDnsReplyArgs {
                                        query: &query,
                                        qname: &qname,
                                        outcome,
                                        cache_key: key,
                                        cache: cache.as_ref(),
                                        domain_ip_cache: domain_ip_cache.as_ref(),
                                        status_slot: dns_status.as_ref(),
                                        live_epoch: &live_epoch,
                                        expected_epoch,
                                        policy_version: policy_ver,
                                        block_rebinding,
                                        now_ms: fin_now_ms,
                                    });
                                if live_epoch.load(Ordering::Acquire) == expected_epoch
                                    && failed_outcome
                                {
                                    dns_failed_flows.fetch_add(1, Ordering::Relaxed);
                                }
                                reply_bytes
                            }
                        }
                    };
                    if !reply.is_empty() && reply.len() <= usize::from(u16::MAX) {
                        let mut framed = Vec::with_capacity(2 + reply.len());
                        framed.extend_from_slice(&(reply.len() as u16).to_be_bytes());
                        framed.extend_from_slice(&reply);
                        let send_err = from_upstream_tx.send(framed).await.is_err();
                        netstack_wake.notify_one();
                        if send_err {
                            return;
                        }
                    }
                }
            }
            let _ = from_upstream_tx.send(Vec::new()).await;
            netstack_wake.notify_one();
        });
    }
}
