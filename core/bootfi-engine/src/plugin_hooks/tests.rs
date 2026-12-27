//! Engine-side helpers integrating `PluginRegistry` hooks safely into `BootfiSession`
//! while preserving fail-closed Kill Switch, RFC 1035 DNS, rebinding, and non-blocking invariants.

use bootfi_model::{
    AppOwner, EngineEvent, IrProtocolContext, NetworkState, PluginAttachmentConfig, ProfileConfig,
    TransportProto,
};
use bootfi_plugin_api::{
    PacketAction, PacketLayer, PacketMeta, PluginDnsFilterRequest, PluginDnsFilterResponse,
    PluginDnsResolveRequest, PluginDnsResolveResponse, PluginPolicyRequest, PluginStrategyRequest,
    StreamMeta,
};
use bootfi_plugin_host::PluginRegistry;
use bootfi_policy::PolicyDecision;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio::sync::mpsc;

use super::hooks::*;

use bootfi_model::{DecisionReason, EngineEventKind, KillSwitchMode, QualityProfile};
use bootfi_plugin_api::{
    BootfiPlugin, PluginCapability, PluginError, PluginHookKind, PluginManifest,
    PluginPolicyResponse, PluginStrategyResponse, PluginStreamInstance, PLUGIN_ABI_VERSION,
    PLUGIN_BUNDLE_FORMAT,
};
use bootfi_transport::build_dns_query;
use std::net::Ipv4Addr;

struct HookMockPlugin {
    manifest: PluginManifest,
    policy: PluginPolicyResponse,
    dns_res: PluginDnsResolveResponse,
    dns_flt: PluginDnsFilterResponse,
    ir_hex: Option<String>,
    pkt_action: PacketAction,
}

impl HookMockPlugin {
    fn new(
        policy: PluginPolicyResponse,
        dns_res: PluginDnsResolveResponse,
        dns_flt: PluginDnsFilterResponse,
        ir_hex: Option<String>,
        pkt_action: PacketAction,
    ) -> Self {
        Self {
            manifest: PluginManifest {
                format: PLUGIN_BUNDLE_FORMAT.to_string(),
                abi_version: PLUGIN_ABI_VERSION,
                id: "org.bootfi.hookmock".to_string(),
                name: "HookMock".to_string(),
                version: "1.0.0".to_string(),
                author: "BootFI".to_string(),
                description: "Mock".to_string(),
                license: "Apache-2.0".to_string(),
                homepage: None,
                capabilities: vec![
                    PluginCapability::PolicyHook,
                    PluginCapability::DnsHook,
                    PluginCapability::StrategyProvider,
                    PluginCapability::PacketFilter,
                    PluginCapability::StreamTransform,
                ],
                hooks: vec![
                    PluginHookKind::PolicyHook,
                    PluginHookKind::DnsHook,
                    PluginHookKind::StrategyProvider,
                    PluginHookKind::PacketFilter,
                    PluginHookKind::StreamTransform,
                ],
                config_schema: Vec::new(),
                network_scope: Default::default(),
                limits: Default::default(),
                min_core_version: None,
                wasm_sha256_hex: String::new(),
            },
            policy,
            dns_res,
            dns_flt,
            ir_hex,
            pkt_action,
        }
    }
}

impl BootfiPlugin for HookMockPlugin {
    fn manifest(&self) -> &PluginManifest {
        &self.manifest
    }
    fn evaluate_policy(
        &self,
        _req: &PluginPolicyRequest,
    ) -> Result<PluginPolicyResponse, PluginError> {
        Ok(self.policy.clone())
    }
    fn resolve_dns(
        &self,
        _req: &PluginDnsResolveRequest,
    ) -> Result<PluginDnsResolveResponse, PluginError> {
        Ok(self.dns_res.clone())
    }
    fn filter_dns_response(
        &self,
        _req: &PluginDnsFilterRequest,
    ) -> Result<PluginDnsFilterResponse, PluginError> {
        Ok(self.dns_flt.clone())
    }
    fn recommend_strategy(
        &self,
        _req: &PluginStrategyRequest,
    ) -> Result<PluginStrategyResponse, PluginError> {
        Ok(PluginStrategyResponse {
            strategy_ir_hex: self.ir_hex.clone(),
            reason: Some("test".to_string()),
            ..Default::default()
        })
    }
    fn filter_packet_outbound(
        &self,
        _meta: &PacketMeta,
        _data: &[u8],
    ) -> Result<PacketAction, PluginError> {
        Ok(self.pkt_action.clone())
    }
    fn filter_packet_inbound(
        &self,
        _meta: &PacketMeta,
        _data: &[u8],
    ) -> Result<PacketAction, PluginError> {
        Ok(self.pkt_action.clone())
    }
    fn open_stream(
        &self,
        _meta: &StreamMeta,
    ) -> Result<Box<dyn PluginStreamInstance>, PluginError> {
        struct NoopStream;
        impl PluginStreamInstance for NoopStream {
            fn transform_outbound(&mut self, d: &[u8]) -> Result<Vec<u8>, PluginError> {
                Ok(d.to_vec())
            }
            fn transform_inbound(&mut self, d: &[u8]) -> Result<Vec<u8>, PluginError> {
                Ok(d.to_vec())
            }
        }
        Ok(Box::new(NoopStream))
    }
}

fn build_a_response(query: &[u8], ip: [u8; 4]) -> Vec<u8> {
    let mut resp = query.to_vec();
    resp[2] = 0x81;
    resp[3] = 0x80;
    resp[6..8].copy_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, 4]);
    resp.extend_from_slice(&ip);
    resp
}

fn all_hooks_att() -> Vec<PluginAttachmentConfig> {
    vec![PluginAttachmentConfig {
        plugin_id: "org.bootfi.hookmock".to_string(),
        enabled: true,
        priority: 1,
        enabled_hooks: vec![
            PluginHookKind::PolicyHook,
            PluginHookKind::DnsHook,
            PluginHookKind::StrategyProvider,
            PluginHookKind::PacketFilter,
            PluginHookKind::StreamTransform,
        ],
        config_json: String::new(),
        secret_refs: std::collections::BTreeMap::new(),
        target_domains: Vec::new(),
        target_node_ids: Vec::new(),
    }]
}

#[test]
fn base64_and_dns_wire_validation_edge_cases() {
    for raw in [&b""[..], b"a", b"ab", b"abc", b"bootfi-plugin"] {
        let enc = encode_base64(raw);
        if raw.is_empty() {
            assert!(enc.is_empty());
            assert!(decode_base64(&enc).is_none());
        } else {
            assert_eq!(decode_base64(&enc).as_deref(), Some(raw));
        }
    }
    assert!(decode_base64("abc").is_none());
    assert!(decode_base64("!!!!").is_none());
    assert_eq!(decode_base64(" YWI= ").as_deref(), Some(&b"ab"[..]));

    let q = match build_dns_query(0x4242, "example.org", 1) {
        Ok(pkt) => pkt,
        Err(e) => panic!("build_dns_query failed: {e}"),
    };
    let pub_resp = build_a_response(&q, [93, 184, 216, 34]);
    let priv_resp = build_a_response(&q, [192, 168, 1, 5]);
    assert!(validate_plugin_dns_wire(
        0x4242,
        "example.org",
        1,
        &pub_resp,
        true
    ));
    assert!(!validate_plugin_dns_wire(
        0x4242,
        "example.org",
        1,
        &priv_resp,
        true
    ));
    assert!(validate_plugin_dns_wire(
        0x4242,
        "example.org",
        1,
        &priv_resp,
        false
    ));
    assert!(!validate_plugin_dns_wire(
        0x9999,
        "example.org",
        1,
        &pub_resp,
        true
    ));
    assert!(!validate_plugin_dns_wire(
        0x4242,
        "other.org",
        1,
        &pub_resp,
        true
    ));
    assert!(!validate_plugin_dns_wire(
        0x4242,
        "example.org",
        1,
        &q,
        true
    ));
    assert!(!validate_plugin_dns_wire(
        0x4242,
        "example.org",
        1,
        &[0u8; 4],
        true
    ));
    let mut bad_qd = pub_resp.clone();
    bad_qd[4..6].copy_from_slice(&2u16.to_be_bytes());
    assert!(!validate_plugin_dns_wire(
        0x4242,
        "example.org",
        1,
        &bad_qd,
        true
    ));
}

#[tokio::test]
async fn policy_dns_strategy_packet_stream_and_event_hooks_behave_safely() {
    let q = match build_dns_query(0x1111, "example.org", 1) {
        Ok(pkt) => pkt,
        Err(e) => panic!("build_dns_query failed: {e}"),
    };
    let pub_resp = build_a_response(&q, [93, 184, 216, 34]);
    let priv_resp = build_a_response(&q, [10, 0, 0, 1]);
    let atts = all_hooks_att();

    // Empty registry short-circuits cleanly
    let empty = Arc::new(PluginRegistry::new());
    let profile = ProfileConfig {
        kill_switch: KillSwitchMode::Selective,
        plugins: atts.clone(),
        ..Default::default()
    };
    let allow = PolicyDecision::AllowCandidates {
        candidates: vec!["n1".to_string(), "n2".to_string()],
        quality: QualityProfile::Default,
        primary_reason: DecisionReason::DirectAllowed,
        private_dns_conflict: false,
    };
    let (d0, h0) = evaluate_plugin_policy_hooks(
        &empty,
        PluginPolicyHookInput {
            profile: &profile,
            owner: &AppOwner::Unknown,
            domain: Some("example.org"),
            dst_ip: IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            dst_port: 443,
            proto: TransportProto::Tcp,
            network: &NetworkState::default(),
            decision: allow.clone(),
        },
    )
    .await;
    assert_eq!(d0, allow);
    assert!(h0.is_none());

    // Block decision is never overridden
    let reg = Arc::new(PluginRegistry::new());
    reg.register_native(Arc::new(HookMockPlugin::new(
        PluginPolicyResponse::PreferNode {
            node_id: "n2".to_string(),
            reason: None,
        },
        PluginDnsResolveResponse::Respond {
            wire_packet_b64: encode_base64(&pub_resp),
        },
        PluginDnsFilterResponse::Replace {
            wire_packet_b64: encode_base64(&priv_resp),
        },
        Some("v1:1000".to_string()),
        PacketAction::Modified(b"mod".to_vec()),
    )));
    let block = PolicyDecision::Block {
        reason: DecisionReason::PluginBlocked,
    };
    let (db, _) = evaluate_plugin_policy_hooks(
        &reg,
        PluginPolicyHookInput {
            profile: &profile,
            owner: &AppOwner::Known {
                uid: 1000,
                package_name: "org.test".to_string(),
            },
            domain: Some("example.org"),
            dst_ip: IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            dst_port: 443,
            proto: TransportProto::Tcp,
            network: &NetworkState::default(),
            decision: block.clone(),
        },
    )
    .await;
    assert_eq!(db, block);

    // PreferNode reorders candidates
    let (dp, _) = evaluate_plugin_policy_hooks(
        &reg,
        PluginPolicyHookInput {
            profile: &profile,
            owner: &AppOwner::Unknown,
            domain: Some("example.org"),
            dst_ip: IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            dst_port: 443,
            proto: TransportProto::Tcp,
            network: &NetworkState::default(),
            decision: allow,
        },
    )
    .await;
    assert!(matches!(
        dp,
        PolicyDecision::AllowCandidates { ref candidates, .. } if candidates.first().map(String::as_str) == Some("n2")
    ));

    // DNS resolve accepts valid public wire response; filter rejects private rebinding replacement
    assert!(matches!(
        run_plugin_dns_resolve(
            &reg,
            PluginDnsResolveInput {
                attachments: &atts,
                query: &q,
                qname: "example.org",
                qtype: 1,
                app_package: None,
                network_transport: None,
                block_rebinding: true,
                is_strict_dns: false,
            },
        )
        .await,
        PluginDnsPreResult::ReplyBytes(b) if b == pub_resp
    ));
    let filtered =
        run_plugin_dns_filter(&reg, &atts, &q, "example.org", 1, pub_resp.clone(), true).await;
    assert_eq!(filtered, pub_resp);

    // BlockNxdomain and RewriteUpstream (denied in Strict, accepted in Balanced for valid https)
    let reg_rw = Arc::new(PluginRegistry::new());
    reg_rw.register_native(Arc::new(HookMockPlugin::new(
        PluginPolicyResponse::Block {
            reason: Some("deny".to_string()),
        },
        PluginDnsResolveResponse::RewriteUpstream {
            doh_url: "https://1.1.1.1/dns-query".to_string(),
        },
        PluginDnsFilterResponse::BlockNxdomain,
        Some("v1:invalid".to_string()),
        PacketAction::Drop,
    )));
    assert!(matches!(
        run_plugin_dns_resolve(
            &reg_rw,
            PluginDnsResolveInput {
                attachments: &atts,
                query: &q,
                qname: "example.org",
                qtype: 1,
                app_package: None,
                network_transport: None,
                block_rebinding: true,
                is_strict_dns: true,
            },
        )
        .await,
        PluginDnsPreResult::Pass
    ));
    assert!(matches!(
        run_plugin_dns_resolve(
            &reg_rw,
            PluginDnsResolveInput {
                attachments: &atts,
                query: &q,
                qname: "example.org",
                qtype: 1,
                app_package: None,
                network_transport: None,
                block_rebinding: true,
                is_strict_dns: false,
            },
        )
        .await,
        PluginDnsPreResult::RewriteDohUrl(u) if u == "https://1.1.1.1/dns-query"
    ));
    let nx =
        run_plugin_dns_filter(&reg_rw, &atts, &q, "example.org", 1, pub_resp.clone(), true).await;
    assert_eq!(nx[3] & 0x0f, 3);

    // Strategy IR valid accepted, invalid dropped (returns None when no fallback fields)
    let ok_ir = request_plugin_strategy_ir(
        &reg,
        PluginStrategyInput {
            attachments: &atts,
            host: Some("example.org"),
            dst_sa: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 443),
            proto: TransportProto::Tcp,
            ir_proto: IrProtocolContext::Tls,
            attempt_index: 0,
            app_package: None,
            network_transport: None,
            last_failure: None,
        },
    )
    .await;
    assert!(ok_ir.and_then(|d| d.strategy_ir).is_some());
    assert!(request_plugin_strategy_ir(
        &reg_rw,
        PluginStrategyInput {
            attachments: &atts,
            host: Some("example.org"),
            dst_sa: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 443),
            proto: TransportProto::Tcp,
            ir_proto: IrProtocolContext::Tls,
            attempt_index: 0,
            app_package: None,
            network_transport: None,
            last_failure: None,
        },
    )
    .await
    .is_none());

    // UDP packet filter modify & drop
    let sa = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 443);
    assert_eq!(
        apply_plugin_packet_filter_udp(
            &reg,
            &atts,
            true,
            PacketLayer::UdpDatagram,
            sa,
            "n1",
            b"in".to_vec()
        )
        .await,
        Some(b"mod".to_vec())
    );
    assert_eq!(
        apply_plugin_packet_filter_udp(
            &reg_rw,
            &atts,
            false,
            PacketLayer::UdpDatagram,
            sa,
            "n1",
            b"in".to_vec()
        )
        .await,
        None
    );

    // Stream wrapper & event emission
    let (c, _s) = tokio::io::duplex(64);
    assert!(maybe_wrap_plugin_stream(
        c,
        &reg,
        PluginStreamWrapInput {
            attachments: &atts,
            flow_id: 1,
            host: None,
            dst_sa: sa,
            node_id: "n1",
            app_package: None,
        },
    )
    .is_some());
    let (tx, mut rx) = mpsc::channel(4);
    let ev = EngineEvent {
        timestamp_ms: 1,
        session_id: 2,
        network_generation: 3,
        policy_version: 4,
        kind: EngineEventKind::PolicyUpdated { policy_version: 4 },
    };
    try_emit_plugin_event(&tx, &ev);
    let notice = match rx.try_recv() {
        Ok(n) => n,
        Err(e) => panic!("expected event notice: {e}"),
    };
    assert_eq!(notice.event_kind, "PolicyUpdated");
}
