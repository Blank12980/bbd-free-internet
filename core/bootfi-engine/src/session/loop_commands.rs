use bootfi_model::{EngineEventKind, NodeId, NodeKind, TransportProto};
use std::collections::HashSet;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::oneshot;

use super::health_and_policy::*;
use super::state::*;
use super::types::*;

pub(super) async fn handle_session_cmd(
    cmd: SessionCmd,
    state: &mut SessionState,
    stop_reply: &mut Option<oneshot::Sender<()>>,
    explicit_stop: &mut bool,
) -> bool {
    match cmd {
        SessionCmd::UpdatePolicy {
            profile,
            secrets,
            plugins,
            reply,
        } => {
            let clean =
                bootfi_model::strip_own_package_from_allow_list(&profile, &state.own_package_name);
            let trusted_ids: HashSet<String> = if let Some(ref spec) = plugins {
                let spec_c = spec.clone();
                let net_bridge = Arc::new(bootfi_transport::TransportPluginNetBridge::new(
                    Arc::clone(&state.protector),
                    state.tls_extra_roots_pem.clone(),
                ));
                let clean_ids: Vec<String> = clean
                    .nodes
                    .iter()
                    .filter_map(|n| match &n.kind {
                        NodeKind::Plugin(pl) if pl.is_encrypted_tunnel => {
                            Some(pl.plugin_id.clone())
                        }
                        _ => None,
                    })
                    .collect();
                tokio::task::spawn_blocking(move || {
                    let cand = bootfi_plugin_host::PluginRegistry::new();
                    let _ = cand.load_from_runtime_spec(&spec_c, net_bridge);
                    clean_ids
                        .into_iter()
                        .filter(|pid| cand.is_trusted_signed(pid))
                        .collect::<HashSet<String>>()
                })
                .await
                .unwrap_or_default()
            } else {
                clean
                    .nodes
                    .iter()
                    .filter_map(|n| match &n.kind {
                        NodeKind::Plugin(pl)
                            if pl.is_encrypted_tunnel
                                && state.plugin_registry.is_trusted_signed(&pl.plugin_id) =>
                        {
                            Some(pl.plugin_id.clone())
                        }
                        _ => None,
                    })
                    .collect()
            };
            let report = bootfi_model::validate_profile_with_plugin_trust(
                &clean,
                &state.own_package_name,
                |pid| trusted_ids.contains(pid),
            );
            if !report.valid {
                let msg = report
                    .errors
                    .first()
                    .map(|e| e.message.clone())
                    .unwrap_or_else(|| "invalid policy".into());
                let _ = reply.send(Err(msg));
                return false;
            }
            let new_ver = state.policy_version + 1;
            let now = state.clock.now_ms();
            let prev_profile = std::mem::replace(&mut state.profile, Arc::new(clean));
            let prev_secrets = std::mem::replace(&mut state.secrets, *secrets);
            let plugins_reloaded = plugins.is_some();
            *state.plugin_attachments.write() = state.profile.plugins.clone();
            state.policy_hook_cache.clear();
            if let Some(spec) = plugins {
                let net_bridge = Arc::new(bootfi_transport::TransportPluginNetBridge::new(
                    Arc::clone(&state.protector),
                    state.tls_extra_roots_pem.clone(),
                ));
                let reg_c = Arc::clone(&state.plugin_registry);
                let atts_c = state.profile.plugins.clone();
                let sec_c = state.secrets.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    let summary = reg_c.load_from_runtime_spec(&spec, net_bridge);
                    tracing::info!(
                        loaded = summary.loaded.len(),
                        rejected = summary.rejected.len(),
                        "reloaded WASM plugin registry"
                    );
                    reg_c.init_attachments(&atts_c, &sec_c);
                })
                .await;
            } else if state.profile.plugins != prev_profile.plugins {
                let reg_c = Arc::clone(&state.plugin_registry);
                let atts_c = state.profile.plugins.clone();
                let sec_c = state.secrets.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    reg_c.init_attachments(&atts_c, &sec_c);
                })
                .await;
            }
            let tuning_only = only_tuning_changed(&prev_profile, &state.profile)
                && state.secrets.diff_keys(&prev_secrets).is_empty();
            state.policy_version = new_ver;
            state.live_context_epoch.fetch_add(1, Ordering::Release);
            state.gfe_cache.allow_ipv6.store(
                state.profile.allow_ipv6 && state.network.has_ipv6,
                Ordering::Relaxed,
            );
            state.dns_cache.clear();
            state.dns_inflight_refresh.lock().clear();
            state.doh_cache.clear();
            state.doh_pool.clear();
            if !tuning_only {
                state.domain_ip_cache.clear();
                state.desync_cache.clear();
                state.inband_orchestrator.clear();
            }
            let tg_cfg_changed = state.profile.nodes.iter().any(|n| {
                if let NodeKind::LocalCompat(new_c) = &n.kind {
                    prev_profile
                        .nodes
                        .iter()
                        .find(|o| o.id == n.id)
                        .is_none_or(|o| match &o.kind {
                            NodeKind::LocalCompat(old_c) => {
                                new_c.telegram_cf_proxy_enabled != old_c.telegram_cf_proxy_enabled
                                    || new_c.telegram_cf_proxy_domains
                                        != old_c.telegram_cf_proxy_domains
                                    || new_c.telegram_ws_relay_url != old_c.telegram_ws_relay_url
                                    || new_c.telegram_dc_ips != old_c.telegram_dc_ips
                            }
                            _ => true,
                        })
                } else {
                    false
                }
            });
            if tg_cfg_changed {
                state.tg_ws_cache.clear();
            }
            state.proxy_pool_caches.lock().clear();
            state.gfe_cache.pool_caches.lock().clear();

            // Identify changed/disabled nodes and apps whose effective rule changed.
            let still_enabled: HashSet<NodeId> = state
                .profile
                .nodes
                .iter()
                .filter(|n| n.enabled)
                .map(|n| n.id.clone())
                .collect();
            let mut changed_nodes: HashSet<NodeId> = HashSet::new();
            for new_node in &state.profile.nodes {
                if let Some(old_node) = prev_profile.nodes.iter().find(|o| o.id == new_node.id) {
                    if (!tuning_only && old_node.kind != new_node.kind) || !new_node.enabled {
                        changed_nodes.insert(new_node.id.clone());
                    }
                }
            }
            let changed_secrets = state.secrets.diff_keys(&prev_secrets);
            for n in &state.profile.nodes {
                let uses_changed_secret = match &n.kind {
                    NodeKind::WireGuard(wg) => {
                        changed_secrets.contains(&wg.private_key_ref)
                            || wg
                                .preshared_key_ref
                                .as_deref()
                                .is_some_and(|r| changed_secrets.contains(r))
                    }
                    NodeKind::Socks5(s5) => s5
                        .password_ref
                        .as_deref()
                        .is_some_and(|r| changed_secrets.contains(r)),
                    NodeKind::HttpProxy(hp) => hp
                        .password_ref
                        .as_deref()
                        .is_some_and(|r| changed_secrets.contains(r)),
                    NodeKind::HttpsProxy(hsp) => hsp
                        .password_ref
                        .as_deref()
                        .is_some_and(|r| changed_secrets.contains(r)),
                    NodeKind::WssRelay(wr) => wr
                        .auth_token_ref
                        .as_deref()
                        .is_some_and(|r| changed_secrets.contains(r)),
                    NodeKind::XhttpRelay(xr) => xr
                        .auth_token_ref
                        .as_deref()
                        .is_some_and(|r| changed_secrets.contains(r)),
                    NodeKind::XdriveRelay(xd) => {
                        xd.auth_token_ref
                            .as_deref()
                            .is_some_and(|r| changed_secrets.contains(r))
                            || xd
                                .s3_secret_key_ref
                                .as_deref()
                                .is_some_and(|r| changed_secrets.contains(r))
                    }
                    NodeKind::WasmTransport(wt) => wt
                        .auth_token_ref
                        .as_deref()
                        .is_some_and(|r| changed_secrets.contains(r)),
                    NodeKind::ProxyPool(pp) => {
                        pp.auth_token_ref
                            .as_deref()
                            .is_some_and(|r| changed_secrets.contains(r))
                            || pp
                                .vless_uuid_ref
                                .as_deref()
                                .is_some_and(|r| changed_secrets.contains(r))
                    }
                    NodeKind::DnsTunnel(_) => false,
                    NodeKind::Vless(v) => changed_secrets.contains(&v.uuid_ref),
                    NodeKind::Hysteria2(h2) => {
                        changed_secrets.contains(&h2.password_ref)
                            || h2
                                .salamander_password_ref
                                .as_deref()
                                .is_some_and(|r| changed_secrets.contains(r))
                    }
                    NodeKind::Warp(w) => w
                        .private_key_ref
                        .as_deref()
                        .is_some_and(|r| changed_secrets.contains(r)),
                    NodeKind::TrustTunnel(tt) => tt
                        .password_ref
                        .as_deref()
                        .is_some_and(|r| changed_secrets.contains(r)),
                    NodeKind::AnyTls(at) => changed_secrets.contains(&at.password_ref),
                    NodeKind::TurnRelay(tr) => changed_secrets.contains(&tr.password_ref),
                    NodeKind::WebRtcSfu(sfu) => sfu
                        .auth_token_ref
                        .as_deref()
                        .is_some_and(|r| changed_secrets.contains(r)),
                    NodeKind::Plugin(pl) => {
                        pl.secret_refs.values().any(|r| changed_secrets.contains(r))
                    }
                    NodeKind::Direct | NodeKind::LocalCompat(_) => false,
                };
                if uses_changed_secret {
                    changed_nodes.insert(n.id.clone());
                }
            }
            let changed_nodes_btree: std::collections::BTreeSet<NodeId> =
                changed_nodes.iter().cloned().collect();
            state.route_engine.update_policy_with_changed_nodes(
                new_ver,
                &state.profile.nodes,
                &changed_nodes_btree,
            );

            let global_tightened = state.profile.kill_switch != prev_profile.kill_switch
                || state.profile.captive_portal_policy != prev_profile.captive_portal_policy
                || state.profile.default_rule != prev_profile.default_rule
                || state.profile.allow_ipv6 != prev_profile.allow_ipv6
                || state.profile.lan_policy != prev_profile.lan_policy
                || state.profile.scope != prev_profile.scope
                || state.profile.rule_precedence != prev_profile.rule_precedence
                || (!tuning_only && state.profile.domain_profiles != prev_profile.domain_profiles)
                || state.profile.smart_dns_catalog != prev_profile.smart_dns_catalog
                || state.profile.plugins != prev_profile.plugins
                || plugins_reloaded;
            if global_tightened || !changed_nodes.is_empty() || tuning_only {
                state.service_health.clear();
                state.last_health_event_ms.clear();
                state.recovery_events_remaining.clear();
            }

            let changed_apps: HashSet<String> = state
                .profile
                .app_rules
                .keys()
                .chain(prev_profile.app_rules.keys())
                .filter(|pkg| state.profile.app_rules.get(*pkg) != prev_profile.app_rules.get(*pkg))
                .cloned()
                .collect();

            let tcp_meta = &state.tcp_flow_meta;
            let abort_pkts = state.netstack.abort_flows_by_node(
                |k, node_id| {
                    !still_enabled.contains(node_id)
                        || changed_nodes.contains(node_id)
                        || global_tightened
                        || tcp_meta
                            .get(k)
                            .is_some_and(|m| changed_apps.contains(&m.app_pkg))
                },
                now,
            );
            for p in abort_pkts {
                state.try_send_tun_out(p);
            }
            state.cleanup_finished_tcp_meta();

            state.wg_flows.retain(|_, meta| {
                still_enabled.contains(&meta.node_id)
                    && !changed_nodes.contains(&meta.node_id)
                    && !global_tightened
                    && !changed_apps.contains(&meta.app_pkg)
            });
            state.udp_nat.retain(|_, u| {
                let keep = still_enabled.contains(&u.node_id)
                    && !changed_nodes.contains(&u.node_id)
                    && !global_tightened
                    && !changed_apps.contains(&u.app_pkg);
                if !keep {
                    u.task.abort();
                }
                keep
            });

            let removed_wg: Vec<NodeId> = state
                .wg_tunnels
                .keys()
                .filter(|id| !still_enabled.contains(*id) || changed_nodes.contains(*id))
                .cloned()
                .collect();
            for id in removed_wg {
                if let Some(entry) = state.wg_tunnels.remove(&id) {
                    entry.shutdown();
                }
            }

            state.emit_event(EngineEventKind::PolicyUpdated {
                policy_version: new_ver,
            });
            let _ = reply.send(Ok(new_ver));
        }
        SessionCmd::NotifyNetworkChange {
            network: net,
            reply,
        } => {
            if net == state.network {
                let _ = reply.send(());
                return false;
            }
            let portal = net.captive_portal;
            let ngen = net.generation;
            let now = state.clock.now_ms();
            state.network = net;
            state.live_context_epoch.fetch_add(1, Ordering::Release);
            state.route_engine.notify_network_change(ngen);
            state.gfe_cache.allow_ipv6.store(
                state.profile.allow_ipv6 && state.network.has_ipv6,
                Ordering::Relaxed,
            );
            state.gfe_cache.cf.clear();
            state.gfe_cache.pool_caches.lock().clear();
            state.dns_tasks.abort_all();
            *state.dns_status.lock() = None;
            state.dns_cache.clear();
            state.dns_inflight_refresh.lock().clear();
            state.doh_cache.clear();
            state.doh_pool.clear();
            state.domain_ip_cache.clear();
            state.desync_cache.clear();
            state.policy_hook_cache.clear();
            state.inband_orchestrator.clear();
            state.tg_ws_cache.clear();
            state.service_health.clear();
            state.last_health_event_ms.clear();
            state.recovery_events_remaining.clear();
            state.proxy_pool_caches.lock().clear();
            // Tear down WireGuard sockets/flows so endpoints re-resolve & rebind to new link.
            for (_, entry) in state.wg_tunnels.drain() {
                entry.shutdown();
            }
            state.wg_flows.clear();
            state.wg_dns_nat.lock().clear();
            let rst_pkts = state.netstack.abort_all(now);
            for p in rst_pkts {
                state.try_send_tun_out(p);
            }
            state.cleanup_finished_tcp_meta();
            for (_, entry) in state.udp_nat.drain() {
                entry.task.abort();
            }
            state.emit_event(EngineEventKind::NetworkChanged {
                network_generation: ngen,
                captive_portal: portal,
            });
            let _ = reply.send(());
        }
        SessionCmd::UpdatePowerState {
            screen_off,
            device_idle,
            power_save_os,
            reply,
        } => {
            let prev = state.power_state;
            let next = RuntimePowerState {
                screen_off,
                device_idle,
                power_save_os,
            };
            state.power_state = next;
            if next.is_sleeping() && !prev.is_sleeping() {
                state.netstack.reclaim_idle_time_wait();
                state.cleanup_finished_tcp_meta();
            }
            if !next.is_sleeping() && prev.is_sleeping() {
                let to_wake: Vec<_> = state
                    .wg_tunnels
                    .values_mut()
                    .filter_map(|e| {
                        if e.needs_rehandshake_on_wake {
                            e.needs_rehandshake_on_wake = false;
                            Some(Arc::clone(&e.tunnel))
                        } else {
                            None
                        }
                    })
                    .collect();
                for tun in to_wake {
                    tokio::spawn(async move {
                        let _ = tun.tick_timers().await;
                    });
                }
            }
            let _ = reply.send(());
        }
        SessionCmd::ExportPcap(reply) => {
            let data = if state.pcap_ring.is_enabled() {
                Some(state.pcap_ring.export_pcap_bytes())
            } else {
                None
            };
            let _ = reply.send(data);
        }
        SessionCmd::SetSiteTracking { enabled, reply } => {
            state.site_tracker.set_enabled(enabled);
            let _ = reply.send(());
        }
        SessionCmd::DrainSiteVisits(reply) => {
            let _ = reply.send(state.site_tracker.drain_records());
        }
        SessionCmd::GetStatus(reply) => {
            let _ = reply.send(state.snapshot());
        }
        SessionCmd::PreviewRoute { request, reply } => {
            let advisories =
                if !state.plugin_registry.is_empty() && !state.profile.plugins.is_empty() {
                    let app_package = match &request.owner {
                        bootfi_model::PreviewOwnerKind::KnownApp { package_name, .. } => {
                            Some(package_name.clone())
                        }
                        bootfi_model::PreviewOwnerKind::UnknownUid => None,
                    };
                    let dst_ip = match request.destination {
                        bootfi_model::PreviewDestinationKind::PublicV4 => "198.51.100.1",
                        bootfi_model::PreviewDestinationKind::PublicV6 => "2001:db8::1",
                        bootfi_model::PreviewDestinationKind::LanV4 => "192.168.1.1",
                        bootfi_model::PreviewDestinationKind::LanV6 => "fd00::1",
                        bootfi_model::PreviewDestinationKind::VirtualDns => "198.18.0.2",
                    };
                    let req_p = bootfi_plugin_api::PluginPolicyRequest {
                        app_package,
                        domain: request.domain.clone(),
                        dst_ip: dst_ip.to_string(),
                        dst_port: request.dst_port.unwrap_or(0),
                        proto: match request.proto {
                            TransportProto::Tcp => bootfi_plugin_api::PacketProto::Tcp,
                            TransportProto::Udp => bootfi_plugin_api::PacketProto::Udp,
                        },
                        candidates: state
                            .profile
                            .nodes
                            .iter()
                            .filter(|n| n.enabled)
                            .map(|n| n.id.clone())
                            .collect(),
                        kill_switch: format!("{:?}", state.profile.kill_switch),
                        network_transport: Some(format!("{:?}", state.network.transport)),
                        config_json: String::new(),
                    };
                    tokio::time::timeout(
                        Duration::from_millis(150),
                        state
                            .plugin_registry
                            .invoke_policy(state.profile.plugins.clone(), req_p),
                    )
                    .await
                    .unwrap_or_default()
                } else {
                    Vec::new()
                };
            let resp = bootfi_policy::preview_route_with_engine_and_advisories(
                &request,
                &state.profile,
                &state.route_engine,
                state.policy_version,
                &state.network,
                true,
                &advisories,
            );
            let _ = reply.send(resp);
        }
        SessionCmd::Stop(reply) => {
            state.live_context_epoch.fetch_add(1, Ordering::Release);
            state.dns_tasks.abort_all();
            let now = state.clock.now_ms();
            let _ = state.netstack.abort_all(now);
            state.tcp_flow_meta.clear();
            state.wg_flows.clear();
            for (_, entry) in state.wg_tunnels.drain() {
                entry.shutdown();
            }
            for (_, entry) in state.udp_nat.drain() {
                entry.task.abort();
            }
            state.emit_event(EngineEventKind::Stopped);
            *explicit_stop = true;
            *stop_reply = Some(reply);
            return true;
        }
    }
    false
}
