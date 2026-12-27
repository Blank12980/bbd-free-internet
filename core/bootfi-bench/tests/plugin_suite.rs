use bootfi_bench::dpi_lab::run_plugin_packet_filter_lab_trial;
use bootfi_engine::{
    create_channel_tun_pair, evaluate_plugin_policy_hooks, request_plugin_strategy_ir,
    run_plugin_dns_resolve, try_build_ipv4_udp_packet, BootfiSession, BootfiSessionConfig,
    NoopEventSink, OwnerResolver, PluginDnsPreResult, TunHandle,
};
use bootfi_model::{
    AppOwner, DecisionReason, NetworkState, PluginAttachmentConfig, ProfileConfig, TransportProto,
};
use bootfi_plugin_api::{BootfiPlugin, PluginHookKind};
use bootfi_plugin_host::PluginRegistry;
use bootfi_plugin_sdk::NativePluginAdapter;
use bootfi_policy::PolicyDecision;
use bootfi_transport::{build_dns_query, NoopProtector};
use smart_route_plugin::SmartRoutePlugin;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;
use xor_obfs_plugin::XorObfsPlugin;

struct FixedOwner;

impl OwnerResolver for FixedOwner {
    fn resolve_owner(
        &self,
        _proto: TransportProto,
        _src: SocketAddr,
        _dst: SocketAddr,
    ) -> AppOwner {
        AppOwner::Known {
            uid: 10042,
            package_name: "com.example.client".to_string(),
        }
    }
}

#[tokio::test]
async fn native_example_plugins_integrate_with_engine_dns_policy_and_dpi_lab() {
    let reg = Arc::new(PluginRegistry::new());
    let xor_plugin: Arc<dyn BootfiPlugin> =
        Arc::new(NativePluginAdapter::new(XorObfsPlugin::default()));
    let smart_plugin: Arc<dyn BootfiPlugin> =
        Arc::new(NativePluginAdapter::new(SmartRoutePlugin::default()));
    reg.register_native(Arc::clone(&xor_plugin));
    reg.register_native(Arc::clone(&smart_plugin));

    let att = PluginAttachmentConfig {
        plugin_id: smart_plugin.manifest().id.clone(),
        enabled: true,
        priority: 10,
        enabled_hooks: vec![
            PluginHookKind::PolicyHook,
            PluginHookKind::DnsHook,
            PluginHookKind::EventObserver,
            PluginHookKind::StrategyProvider,
            PluginHookKind::SubscriptionParser,
        ],
        config_json: r#"{"blocked_domains":["*.blocked.test"],"preferred_node_id":"wg1","strategy_ir_hex":"v1:1121100200"}"#.to_string(),
        secret_refs: Default::default(),
        target_domains: Vec::new(),
        target_node_ids: Vec::new(),
    };

    // 1. PolicyHook tightening works and cannot bypass blocks.
    let mut profile = ProfileConfig::default();
    profile.plugins.push(att.clone());
    let (dec, _) = evaluate_plugin_policy_hooks(
        &reg,
        bootfi_engine::PluginPolicyHookInput {
            profile: &profile,
            owner: &AppOwner::Unknown,
            domain: Some("ads.blocked.test"),
            dst_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)),
            dst_port: 443,
            proto: TransportProto::Tcp,
            network: &NetworkState::default(),
            decision: PolicyDecision::AllowCandidates {
                candidates: vec!["direct".to_string()],
                quality: bootfi_model::QualityProfile::Default,
                primary_reason: DecisionReason::DirectAllowed,
                private_dns_conflict: false,
            },
        },
    )
    .await;
    assert_eq!(
        dec,
        PolicyDecision::Block {
            reason: DecisionReason::PluginBlocked
        }
    );

    // 2. DnsHook returns NXDOMAIN for blocked domains and live BootfiSession serves it.
    let q = match build_dns_query(0xBEEF, "sub.blocked.test", 1) {
        Ok(b) => b,
        Err(e) => panic!("build_dns_query failed: {e}"),
    };
    let pre = run_plugin_dns_resolve(
        &reg,
        bootfi_engine::PluginDnsResolveInput {
            attachments: std::slice::from_ref(&att),
            query: &q,
            qname: "sub.blocked.test",
            qtype: 1,
            app_package: None,
            network_transport: None,
            block_rebinding: true,
            is_strict_dns: false,
        },
    )
    .await;
    match pre {
        PluginDnsPreResult::ReplyBytes(resp) => {
            assert_eq!(resp[3] & 0x0F, 3); // NXDOMAIN
        }
        _ => panic!("expected NXDOMAIN reply from plugin"),
    }

    // Filter hook leaves valid responses intact when plugin returns Pass.
    let filtered = apply_plugin_dns_filter_pass(&reg, std::slice::from_ref(&att), &q).await;
    assert_eq!(filtered, q);

    // 3. Live BootfiSession answers NXDOMAIN via DnsHook plugin and emits observer events.
    let (engine_tun, client_tun) = create_channel_tun_pair(32);
    let cfg = BootfiSessionConfig {
        profile,
        plugin_registry: Arc::clone(&reg),
        connect_timeout: Duration::from_secs(2),
        ..BootfiSessionConfig::default()
    };
    let handle = BootfiSession::start_with_system_clock(
        cfg,
        TunHandle::Channel(engine_tun),
        Arc::new(NoopProtector),
        Arc::new(FixedOwner),
        Arc::new(NoopEventSink),
    );
    let Some(dns_pkt) = try_build_ipv4_udp_packet(
        SocketAddrV4::new(Ipv4Addr::new(10, 88, 0, 1), 54321),
        SocketAddrV4::new(Ipv4Addr::new(10, 88, 0, 2), 53),
        &q,
    ) else {
        panic!("failed to build UDP DNS packet");
    };
    assert!(client_tun.send(dns_pkt).await.is_ok());
    let reply = tokio::time::timeout(Duration::from_secs(3), client_tun.recv()).await;
    let Ok(Some(raw_reply)) = reply else {
        panic!("expected NXDOMAIN DNS reply from BootfiSession");
    };
    assert!(raw_reply.len() > 28 + 12);
    let rcode = raw_reply[28 + 3] & 0x0F;
    assert_eq!(rcode, 3, "expected NXDOMAIN (rcode 3)");
    handle.stop(Duration::from_secs(2)).await;

    // 4. StrategyProvider & SubscriptionParser plugin hooks.
    let strategy_opt = request_plugin_strategy_ir(
        &reg,
        bootfi_engine::PluginStrategyInput {
            attachments: std::slice::from_ref(&att),
            host: Some("video.example"),
            dst_sa: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 10), 443)),
            proto: TransportProto::Tcp,
            ir_proto: bootfi_model::IrProtocolContext::Tls,
            attempt_index: 0,
            app_package: None,
            network_transport: None,
            last_failure: None,
        },
    )
    .await;
    assert!(
        strategy_opt.is_some(),
        "expected validated StrategyIr from smart-route-plugin"
    );

    let (sub_uris, sub_nodes, sub_warnings) = bootfi_transport::parse_subscription_with_plugins(
        Arc::clone(&reg),
        vec![att],
        "bootfi-custom://edge.example.org:8443#Edge1\n".to_string(),
        None,
        16,
    )
    .await;
    assert_eq!(sub_uris, vec!["https://edge.example.org:8443"]);
    assert_eq!(sub_nodes.len(), 1);
    assert!(sub_warnings.is_empty());

    // 5. DPI Lab evaluates XorObfsPlugin packet filter stealth metrics.
    let (roundtrip_ok, entropy, popcount) = run_plugin_packet_filter_lab_trial(
        xor_plugin.as_ref(),
        "blocked.example",
        &[b"GET / HTTP/1.1\r\nHost: blocked.example\r\n\r\n".to_vec()],
    );
    assert!(roundtrip_ok);
    assert!(entropy > 1.0);
    assert!(popcount > 0.0 && popcount < 8.0);
}

async fn apply_plugin_dns_filter_pass(
    reg: &Arc<PluginRegistry>,
    atts: &[PluginAttachmentConfig],
    q: &[u8],
) -> Vec<u8> {
    bootfi_engine::run_plugin_dns_filter(reg, atts, q, "ok.example", 1, q.to_vec(), true).await
}
