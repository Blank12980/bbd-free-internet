use bootfi_model::{
    NodeConfig, NodeKind, PluginAttachmentConfig, PluginNodeConfig, ProfileConfig, SecretBundle,
};
use bootfi_plugin_api::{
    BootfiPlugin, PacketAction, PacketMeta, PluginAutoTuneRequest, PluginAutoTuneResponse,
    PluginCapability, PluginDiagCheckResult, PluginDiagRequest, PluginDiagResponse,
    PluginDnsFilterRequest, PluginDnsFilterResponse, PluginDnsResolveRequest,
    PluginDnsResolveResponse, PluginError, PluginEventNotice, PluginHookKind, PluginInitPayload,
    PluginManifest, PluginNetworkScope, PluginPolicyRequest, PluginPolicyResponse,
    PluginResourceLimits, PluginRuntimeSpec, PluginStrategyRequest, PluginStrategyResponse,
    PluginSubscriptionParseRequest, PluginSubscriptionParseResponse, PluginTrustPolicy,
    PluginTrustStatus, PLUGIN_ABI_VERSION, PLUGIN_BUNDLE_FORMAT,
};
use bootfi_plugin_host::{
    canonical_signing_payload, compute_bundle_sha256_hex, generate_ed25519_keypair,
    inspect_plugin_bundle, pack_unsigned_plugin_bundle, sign_plugin_bundle,
    validate_host_against_scope, validate_host_port_against_scope, verify_plugin_bundle,
    DefaultPluginNetBridge, PluginNetBridge, PluginRegistry,
};
use std::collections::BTreeMap;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn push_uleb(out: &mut Vec<u8>, mut val: usize) {
    loop {
        let mut byte = (val & 0x7f) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if val == 0 {
            break;
        }
    }
}

fn push_section(out: &mut Vec<u8>, id: u8, payload: &[u8]) {
    out.push(id);
    push_uleb(out, payload.len());
    out.extend_from_slice(payload);
}

fn push_name(out: &mut Vec<u8>, name: &str) {
    push_uleb(out, name.len());
    out.extend_from_slice(name.as_bytes());
}

fn minimal_valid_wasm() -> Vec<u8> {
    let mut wasm = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    let mut types = vec![3];
    types.extend_from_slice(&[0x60, 0, 1, 0x7f]); // () -> i32
    types.extend_from_slice(&[0x60, 1, 0x7f, 1, 0x7f]); // (i32) -> i32
    types.extend_from_slice(&[0x60, 2, 0x7f, 0x7f, 0]); // (i32, i32) -> ()
    push_section(&mut wasm, 1, &types);
    push_section(&mut wasm, 3, &[3, 0, 1, 2]);
    push_section(&mut wasm, 5, &[1, 0x01, 0x02, 0x04]);
    let mut exp = vec![4];
    push_name(&mut exp, "memory");
    exp.extend_from_slice(&[0x02, 0x00]);
    push_name(&mut exp, "bf_abi_version");
    exp.extend_from_slice(&[0x00, 0]);
    push_name(&mut exp, "bf_alloc");
    exp.extend_from_slice(&[0x00, 1]);
    push_name(&mut exp, "bf_dealloc");
    exp.extend_from_slice(&[0x00, 2]);
    push_section(&mut wasm, 7, &exp);
    let b0 = vec![0x00, 0x41, 0x01, 0x0b];
    let b1 = vec![0x00, 0x41, 0x80, 0x08, 0x0b];
    let b2 = vec![0x00, 0x0b];
    let mut code = vec![3];
    for b in [b0, b1, b2] {
        push_uleb(&mut code, b.len());
        code.extend_from_slice(&b);
    }
    push_section(&mut wasm, 10, &code);
    wasm
}

fn minimal_wasm_missing_alloc() -> Vec<u8> {
    let mut wasm = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    push_section(&mut wasm, 1, &[1, 0x60, 0, 1, 0x7f]);
    push_section(&mut wasm, 3, &[1, 0]);
    push_section(&mut wasm, 5, &[1, 0x01, 0x02, 0x04]);
    let mut exp = vec![2];
    push_name(&mut exp, "memory");
    exp.extend_from_slice(&[0x02, 0x00]);
    push_name(&mut exp, "bf_abi_version");
    exp.extend_from_slice(&[0x00, 0]);
    push_section(&mut wasm, 7, &exp);
    push_section(&mut wasm, 10, &[1, 4, 0x00, 0x41, 0x01, 0x0b]);
    wasm
}

fn sample_manifest(id: &str) -> PluginManifest {
    PluginManifest {
        format: PLUGIN_BUNDLE_FORMAT.to_string(),
        abi_version: PLUGIN_ABI_VERSION,
        id: id.to_string(),
        name: "Host Test".to_string(),
        version: "1.0.0".to_string(),
        author: "BootFI".to_string(),
        description: "Test".to_string(),
        license: "Apache-2.0".to_string(),
        homepage: None,
        capabilities: Vec::new(),
        hooks: Vec::new(),
        config_schema: Vec::new(),
        network_scope: PluginNetworkScope::default(),
        limits: PluginResourceLimits::default(),
        min_core_version: None,
        wasm_sha256_hex: String::new(),
    }
}

struct MockAllHooksPlugin {
    manifest: PluginManifest,
    inits: Mutex<Vec<PluginInitPayload>>,
    events: Mutex<Vec<String>>,
    drop_packet: bool,
}

impl MockAllHooksPlugin {
    fn new(id: &str, drop_packet: bool) -> Self {
        let caps = vec![
            PluginCapability::PacketFilter,
            PluginCapability::StrategyProvider,
            PluginCapability::PolicyHook,
            PluginCapability::DnsHook,
            PluginCapability::DiagnosticProbe,
            PluginCapability::AutoTuneAdvisor,
            PluginCapability::SubscriptionParser,
            PluginCapability::EventObserver,
        ];
        let hooks = vec![
            PluginHookKind::PacketFilter,
            PluginHookKind::StrategyProvider,
            PluginHookKind::PolicyHook,
            PluginHookKind::DnsHook,
            PluginHookKind::DiagnosticProbe,
            PluginHookKind::AutoTuneAdvisor,
            PluginHookKind::SubscriptionParser,
            PluginHookKind::EventObserver,
        ];
        let mut manifest = sample_manifest(id);
        manifest.capabilities = caps;
        manifest.hooks = hooks;
        Self {
            manifest,
            inits: Mutex::new(Vec::new()),
            events: Mutex::new(Vec::new()),
            drop_packet,
        }
    }
}

impl BootfiPlugin for MockAllHooksPlugin {
    fn manifest(&self) -> &PluginManifest {
        &self.manifest
    }
    fn init(&self, payload: &PluginInitPayload) -> Result<(), PluginError> {
        self.inits
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(payload.clone());
        Ok(())
    }
    fn filter_packet_outbound(
        &self,
        _meta: &PacketMeta,
        data: &[u8],
    ) -> Result<PacketAction, PluginError> {
        if self.drop_packet {
            Ok(PacketAction::Drop)
        } else {
            Ok(PacketAction::Modified(
                data.iter().map(|b| b ^ 0x0f).collect(),
            ))
        }
    }
    fn filter_packet_inbound(
        &self,
        _meta: &PacketMeta,
        data: &[u8],
    ) -> Result<PacketAction, PluginError> {
        if self.drop_packet {
            Ok(PacketAction::Drop)
        } else {
            Ok(PacketAction::Modified(
                data.iter().map(|b| b ^ 0x0f).collect(),
            ))
        }
    }
    fn recommend_strategy(
        &self,
        _req: &PluginStrategyRequest,
    ) -> Result<PluginStrategyResponse, PluginError> {
        Ok(PluginStrategyResponse {
            strategy_ir_hex: Some("v1:1000".to_string()),
            ..Default::default()
        })
    }
    fn evaluate_policy(
        &self,
        _req: &PluginPolicyRequest,
    ) -> Result<PluginPolicyResponse, PluginError> {
        Ok(PluginPolicyResponse::PreferNode {
            node_id: "n1".to_string(),
            reason: None,
        })
    }
    fn resolve_dns(
        &self,
        _req: &PluginDnsResolveRequest,
    ) -> Result<PluginDnsResolveResponse, PluginError> {
        Ok(PluginDnsResolveResponse::BlockNxdomain)
    }
    fn filter_dns_response(
        &self,
        _req: &PluginDnsFilterRequest,
    ) -> Result<PluginDnsFilterResponse, PluginError> {
        Ok(PluginDnsFilterResponse::BlockNxdomain)
    }
    fn run_diagnostic(&self, _req: &PluginDiagRequest) -> Result<PluginDiagResponse, PluginError> {
        Ok(PluginDiagResponse {
            checks: vec![PluginDiagCheckResult {
                id: "ok1".to_string(),
                label: "OK".to_string(),
                ok: true,
                rtt_ms: Some(3),
                detail: None,
            }],
        })
    }
    fn advise_autotune(
        &self,
        _req: &PluginAutoTuneRequest,
    ) -> Result<PluginAutoTuneResponse, PluginError> {
        Ok(PluginAutoTuneResponse {
            preferred_node_id: Some("edge1".to_string()),
            ..Default::default()
        })
    }
    fn parse_subscription(
        &self,
        _req: &PluginSubscriptionParseRequest,
    ) -> Result<PluginSubscriptionParseResponse, PluginError> {
        Ok(PluginSubscriptionParseResponse {
            uris: vec!["socks5://1.2.3.4:1080".to_string()],
            warnings: vec!["w1".to_string()],
            ..Default::default()
        })
    }
    fn observe_event(&self, event: &PluginEventNotice) {
        self.events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(event.event_kind.clone());
    }
}

#[test]
fn crypto_and_net_bridge_edge_cases() {
    let wasm = minimal_valid_wasm();
    let m = sample_manifest("org.bootfi.crypto");
    assert!(canonical_signing_payload(&m, &wasm).is_ok());
    assert!(pack_unsigned_plugin_bundle(m.clone(), b"").is_err());
    assert!(pack_unsigned_plugin_bundle(m.clone(), b"not-wasm-bytes").is_err());
    assert!(sign_plugin_bundle(m.clone(), &wasm, b"bad-key").is_err());

    let (pkcs8, pub_hex) = match generate_ed25519_keypair() {
        Ok(v) => v,
        Err(e) => panic!("keygen failed: {e}"),
    };
    let signed = match sign_plugin_bundle(m.clone(), &wasm, &pkcs8) {
        Ok(b) => b,
        Err(e) => panic!("sign failed: {e}"),
    };

    // Wrong format, bad sha256, short sig, bad hex trusted key, wrong pubkey
    let mut bad_fmt = signed.clone();
    bad_fmt.format = "bad/v0".to_string();
    assert!(verify_plugin_bundle(&bad_fmt, &PluginTrustPolicy::default()).is_err());
    assert!(!inspect_plugin_bundle(&bad_fmt, &PluginTrustPolicy::default()).ok);

    let mut bad_sha = signed.clone();
    bad_sha.manifest.wasm_sha256_hex = "0".repeat(64);
    assert!(verify_plugin_bundle(&bad_sha, &PluginTrustPolicy::default()).is_err());

    let mut bad_sig_hex = signed.clone();
    bad_sig_hex.signature_hex = Some("zzzz".to_string());
    assert!(verify_plugin_bundle(&bad_sig_hex, &PluginTrustPolicy::default()).is_err());

    let mut short_sig = signed.clone();
    short_sig.signature_hex = Some("abcd".to_string());
    assert!(verify_plugin_bundle(&short_sig, &PluginTrustPolicy::default()).is_err());

    let bad_trust = PluginTrustPolicy {
        trusted_signer_pubkeys_hex: vec!["nothex".to_string(), "aa".to_string(), "00".repeat(32)],
        ..Default::default()
    };
    assert!(verify_plugin_bundle(&signed, &bad_trust).is_err());

    // Tampered signature for trusted signer hint -> SignatureInvalid
    let mut tampered_sig = signed.clone();
    tampered_sig.signature_hex = Some("00".repeat(64));
    let good_trust = PluginTrustPolicy {
        trusted_signer_pubkeys_hex: vec![pub_hex.clone()],
        ..Default::default()
    };
    assert!(matches!(
        verify_plugin_bundle(&tampered_sig, &good_trust),
        Err(PluginError::SignatureInvalid(_))
    ));

    // Missing required ABI export -> inspect_plugin_bundle fails cleanly
    let bad_abi_wasm = minimal_wasm_missing_alloc();
    let bad_abi = match sign_plugin_bundle(m, &bad_abi_wasm, &pkcs8) {
        Ok(b) => b,
        Err(e) => panic!("sign bad abi failed: {e}"),
    };
    let rep = inspect_plugin_bundle(&bad_abi, &good_trust);
    assert!(!rep.ok);
    assert!(rep.error.unwrap_or_default().contains("bf_alloc"));

    // Corrupt WASM bytes inside bundle
    let mut corrupt_wasm = signed.clone();
    corrupt_wasm.wasm_base64 = "!!!".to_string();
    assert!(!inspect_plugin_bundle(&corrupt_wasm, &good_trust).ok);

    // DefaultPluginNetBridge SSRF, IPv6, zero timeout, loopback
    let bridge = DefaultPluginNetBridge::default();
    assert!(bridge.protect_fd(1).is_ok());
    assert!(bridge.extra_roots_pem().is_empty());
    assert!(!bridge.allow_loopback_for_test());
    assert!(matches!(
        bridge.resolve_public_addrs("93.184.216.34", 443, false, Duration::ZERO),
        Err(PluginError::Timeout(_))
    ));
    assert!(matches!(
        bridge.resolve_public_addrs("93.184.216.34", 443, false, Duration::from_secs(1)),
        Ok(v) if v.len() == 1
    ));
    assert!(matches!(
        bridge.resolve_public_addrs(
            "2606:2800:220:1:248:1893:25c8:1946",
            443,
            false,
            Duration::from_secs(1)
        ),
        Err(PluginError::ScopeDenied(_))
    ));
    assert!(matches!(
        bridge.resolve_public_addrs("2606:2800:220:1:248:1893:25c8:1946", 443, true, Duration::from_secs(1)),
        Ok(v) if v.len() == 1
    ));
    assert!(matches!(
        bridge.resolve_public_addrs("10.0.0.1", 443, false, Duration::from_secs(1)),
        Err(PluginError::SsrfBlocked(_))
    ));
    assert!(matches!(
        bridge.resolve_public_addrs("127.0.0.1", 443, false, Duration::from_secs(1)),
        Err(PluginError::SsrfBlocked(_))
    ));
    let loop_bridge = DefaultPluginNetBridge {
        allow_loopback_for_test: true,
        extra_roots_pem: Vec::new(),
    };
    assert!(loop_bridge
        .resolve_public_addrs("127.0.0.1", 8080, false, Duration::from_secs(1))
        .is_ok());

    let scope = PluginNetworkScope {
        allowed_hosts: vec!["exact.example".to_string(), "*.sub.example".to_string()],
        allowed_ports: vec![443, 8443],
        allow_ipv6: false,
    };
    assert!(validate_host_against_scope(&scope, "exact.example", false).is_ok());
    assert!(validate_host_against_scope(&scope, "a.sub.example", false).is_ok());
    assert!(validate_host_against_scope(&scope, "other.example", false).is_err());
    assert!(validate_host_against_scope(&scope, "", false).is_err());
    assert!(validate_host_port_against_scope(&scope, "exact.example", 0, false).is_err());
    assert!(validate_host_port_against_scope(&scope, "exact.example", 80, false).is_err());
    assert!(validate_host_port_against_scope(&scope, "exact.example", 8443, false).is_ok());
}

#[tokio::test]
async fn registry_loads_routes_all_hooks_and_enforces_tunnel_trust() {
    let reg = Arc::new(PluginRegistry::new());
    assert!(reg.is_empty());
    assert!(!format!("{reg:?}").is_empty());

    let plugin = Arc::new(MockAllHooksPlugin::new("org.bootfi.all", false));
    reg.register_native(Arc::clone(&plugin) as Arc<dyn BootfiPlugin>);
    assert!(!reg.is_empty());
    assert!(reg.is_trusted_signed("org.bootfi.all"));

    // Load a dev-pinned unsigned WASM plugin and verify tunnel trust is stripped for it
    let wasm = minimal_valid_wasm();
    let unsigned = match pack_unsigned_plugin_bundle(sample_manifest("org.bootfi.dev"), &wasm) {
        Ok(b) => b,
        Err(e) => panic!("pack failed: {e}"),
    };
    let pin = match compute_bundle_sha256_hex(&unsigned) {
        Ok(h) => h,
        Err(e) => panic!("hash failed: {e}"),
    };
    let spec = PluginRuntimeSpec {
        enabled: true,
        trust: PluginTrustPolicy {
            allow_unsigned_dev: true,
            trusted_signer_pubkeys_hex: Vec::new(),
            pinned_dev_sha256_hex: vec![pin],
        },
        bundles: vec![unsigned.clone(), {
            let mut bad = unsigned;
            bad.manifest.id = "org.bootfi.bad".to_string();
            bad.manifest.wasm_sha256_hex = "0".repeat(64);
            bad
        }],
    };
    let summary = reg.load_from_runtime_spec(&spec, Arc::new(DefaultPluginNetBridge::default()));
    assert_eq!(summary.loaded.len(), 1);
    assert_eq!(summary.rejected.len(), 1);
    assert!(matches!(
        reg.trust_status("org.bootfi.dev"),
        Some(PluginTrustStatus::UnsignedDevPinned { .. })
    ));
    assert!(!reg.is_trusted_signed("org.bootfi.dev"));

    let mut profile = ProfileConfig {
        nodes: vec![NodeConfig {
            id: "pl1".to_string(),
            name: "Plugin Node".to_string(),
            enabled: true,
            priority: 1,
            kind: NodeKind::Plugin(PluginNodeConfig {
                plugin_id: "org.bootfi.dev".to_string(),
                config_json: String::new(),
                secret_refs: BTreeMap::new(),
                supports_tcp: true,
                supports_udp: false,
                is_encrypted_tunnel: true,
                allow_ipv6: false,
                remote_dns: false,
                desync_mode: Default::default(),
            }),
        }],
        ..Default::default()
    };
    reg.enforce_plugin_tunnel_trust(&mut profile);
    assert!(matches!(
        &profile.nodes[0].kind,
        NodeKind::Plugin(p) if !p.is_encrypted_tunnel
    ));

    // Attachment init + secret resolution + duplicate native plugin priority warning
    let mut secret_refs = BTreeMap::new();
    secret_refs.insert("tok".to_string(), "my_secret".to_string());
    let mut secrets = SecretBundle::default();
    secrets.insert("my_secret", "s3cr3t");
    let atts = vec![
        PluginAttachmentConfig {
            plugin_id: "org.bootfi.all".to_string(),
            enabled: true,
            priority: 10,
            enabled_hooks: vec![
                PluginHookKind::PacketFilter,
                PluginHookKind::StrategyProvider,
                PluginHookKind::PolicyHook,
                PluginHookKind::DnsHook,
                PluginHookKind::DiagnosticProbe,
                PluginHookKind::AutoTuneAdvisor,
                PluginHookKind::SubscriptionParser,
                PluginHookKind::EventObserver,
            ],
            target_domains: vec!["*.example.org".to_string()],
            target_node_ids: Vec::new(),
            config_json: r#"{"k":1}"#.to_string(),
            secret_refs,
        },
        PluginAttachmentConfig {
            plugin_id: "org.bootfi.all".to_string(),
            enabled: true,
            priority: 20,
            enabled_hooks: vec![PluginHookKind::DiagnosticProbe],
            target_domains: Vec::new(),
            target_node_ids: Vec::new(),
            config_json: r#"{"k":2}"#.to_string(),
            secret_refs: BTreeMap::new(),
        },
    ];
    reg.init_attachments(&atts, &secrets);
    assert_eq!(
        plugin.inits.lock().unwrap_or_else(|e| e.into_inner()).len(),
        1
    );

    let strat = reg
        .invoke_strategy(
            atts.clone(),
            PluginStrategyRequest {
                host: Some("api.example.org".to_string()),
                ..Default::default()
            },
        )
        .await;
    assert_eq!(
        strat.and_then(|s| s.strategy_ir_hex),
        Some("v1:1000".to_string())
    );
    let pol = reg
        .invoke_policy(
            atts.clone(),
            PluginPolicyRequest {
                domain: Some("api.example.org".to_string()),
                ..Default::default()
            },
        )
        .await;
    assert_eq!(pol.len(), 1);
    assert_eq!(
        reg.invoke_dns_resolve(
            atts.clone(),
            PluginDnsResolveRequest {
                qname: "api.example.org".to_string(),
                qtype: 1,
                ..Default::default()
            },
        )
        .await,
        PluginDnsResolveResponse::BlockNxdomain
    );
    assert_eq!(
        reg.invoke_dns_filter(
            atts.clone(),
            PluginDnsFilterRequest {
                qname: "api.example.org".to_string(),
                qtype: 1,
                wire_response_b64: String::new(),
                config_json: String::new(),
            },
        )
        .await,
        PluginDnsFilterResponse::BlockNxdomain
    );

    let meta = PacketMeta {
        host: Some("api.example.org".to_string()),
        ..Default::default()
    };
    let enc = match reg
        .invoke_packet_outbound(atts.clone(), meta.clone(), b"boot".to_vec())
        .await
    {
        Ok(PacketAction::Modified(v)) => v,
        other => panic!("unexpected packet out: {other:?}"),
    };
    let dec = match reg.invoke_packet_inbound(atts.clone(), meta, enc).await {
        Ok(PacketAction::Modified(v)) => v,
        other => panic!("unexpected packet in: {other:?}"),
    };
    assert_eq!(dec, b"boot");

    let global_atts = vec![PluginAttachmentConfig {
        plugin_id: "org.bootfi.all".to_string(),
        enabled: true,
        priority: 1,
        enabled_hooks: vec![
            PluginHookKind::DiagnosticProbe,
            PluginHookKind::AutoTuneAdvisor,
            PluginHookKind::SubscriptionParser,
            PluginHookKind::EventObserver,
        ],
        target_domains: Vec::new(),
        target_node_ids: Vec::new(),
        config_json: String::new(),
        secret_refs: BTreeMap::new(),
    }];
    assert_eq!(
        reg.invoke_diagnostic(global_atts.clone(), PluginDiagRequest::default())
            .await
            .checks
            .len(),
        1
    );
    assert_eq!(
        reg.invoke_autotune(global_atts.clone(), PluginAutoTuneRequest::default())
            .await
            .len(),
        1
    );
    assert_eq!(
        reg.invoke_subscription_parse(
            global_atts.clone(),
            PluginSubscriptionParseRequest {
                raw_content: "x".to_string(),
                ..Default::default()
            },
        )
        .await
        .uris
        .len(),
        1
    );

    // Event observer task receives notice asynchronously
    let shared_atts = Arc::new(parking_lot::RwLock::new(global_atts));
    let tx = reg.spawn_event_dispatcher(shared_atts);
    assert!(tx
        .send(PluginEventNotice {
            event_kind: "ready".to_string(),
            ..Default::default()
        })
        .await
        .is_ok());
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(
        *plugin.events.lock().unwrap_or_else(|e| e.into_inner()),
        vec!["ready".to_string()]
    );

    // Disabling runtime spec clears WASM plugins while keeping native plugin
    let _ = reg.load_from_runtime_spec(
        &PluginRuntimeSpec::default(),
        Arc::new(DefaultPluginNetBridge::default()),
    );
    assert!(reg.get("org.bootfi.dev").is_none());
    assert!(reg.get("org.bootfi.all").is_some());
}

#[test]
fn plugin_cli_keygen_pack_verify_inspect_and_errors() {
    let bin = env!("CARGO_BIN_EXE_bootfi-plugin-cli");
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = std::env::temp_dir().join(format!("bootfi-plugin-cli-test-{nanos}"));
    if let Err(e) = std::fs::create_dir_all(&tmp) {
        panic!("mkdir failed: {e}");
    }
    let priv_path = tmp.join("k.pkcs8");
    let pub_path = tmp.join("k.pub.hex");
    let manifest_path = tmp.join("manifest.json");
    let wasm_path = tmp.join("plugin.wasm");
    let signed_path = tmp.join("signed.bfplug");
    let unsigned_path = tmp.join("unsigned.bfplug");

    let manifest_json = match serde_json::to_string(&sample_manifest("org.bootfi.cli")) {
        Ok(s) => s,
        Err(e) => panic!("serialize manifest: {e}"),
    };
    if let Err(e) = std::fs::write(&manifest_path, manifest_json) {
        panic!("write manifest: {e}");
    }
    if let Err(e) = std::fs::write(&wasm_path, minimal_valid_wasm()) {
        panic!("write wasm: {e}");
    }

    let keygen = match Command::new(bin)
        .args([
            "keygen",
            "--priv",
            &priv_path.to_string_lossy(),
            "--pub",
            &pub_path.to_string_lossy(),
        ])
        .output()
    {
        Ok(o) => o,
        Err(e) => panic!("run keygen: {e}"),
    };
    assert!(
        keygen.status.success(),
        "{}",
        String::from_utf8_lossy(&keygen.stderr)
    );
    let pub_hex = match std::fs::read_to_string(&pub_path) {
        Ok(s) => s.trim().to_string(),
        Err(e) => panic!("read pub: {e}"),
    };
    assert_eq!(pub_hex.len(), 64);

    // Pack signed & unsigned
    let pack_signed = match Command::new(bin)
        .args([
            "pack",
            "--manifest",
            &manifest_path.to_string_lossy(),
            "--wasm",
            &wasm_path.to_string_lossy(),
            "--out",
            &signed_path.to_string_lossy(),
            "--key",
            &priv_path.to_string_lossy(),
        ])
        .output()
    {
        Ok(o) => o,
        Err(e) => panic!("run pack signed: {e}"),
    };
    assert!(pack_signed.status.success());

    let pack_unsigned = match Command::new(bin)
        .args([
            "pack",
            "--manifest",
            &manifest_path.to_string_lossy(),
            "--wasm",
            &wasm_path.to_string_lossy(),
            "--out",
            &unsigned_path.to_string_lossy(),
        ])
        .output()
    {
        Ok(o) => o,
        Err(e) => panic!("run pack unsigned: {e}"),
    };
    assert!(pack_unsigned.status.success());

    // Verify signed succeeds with --pub-hex, fails without it
    assert!(Command::new(bin)
        .args([
            "verify",
            "--bundle",
            &signed_path.to_string_lossy(),
            "--pub-hex",
            &pub_hex
        ])
        .output()
        .is_ok_and(|o| o.status.success()));
    assert!(Command::new(bin)
        .args(["verify", "--bundle", &unsigned_path.to_string_lossy()])
        .output()
        .is_ok_and(|o| !o.status.success()));

    // Inspect signed succeeds & prints JSON; inspect unsigned fails cleanly
    let insp_ok = match Command::new(bin)
        .args([
            "inspect",
            "--bundle",
            &signed_path.to_string_lossy(),
            "--pub-hex",
            &pub_hex,
        ])
        .output()
    {
        Ok(o) => o,
        Err(e) => panic!("run inspect: {e}"),
    };
    assert!(insp_ok.status.success());
    assert!(String::from_utf8_lossy(&insp_ok.stdout).contains("org.bootfi.cli"));

    // Error paths: unknown command, bad --pub-hex, bad --pin-sha256, missing flag, missing file
    assert!(Command::new(bin)
        .args(["bogus"])
        .output()
        .is_ok_and(|o| !o.status.success()));
    assert!(Command::new(bin)
        .args([
            "verify",
            "--bundle",
            &signed_path.to_string_lossy(),
            "--pub-hex",
            "short"
        ])
        .output()
        .is_ok_and(|o| !o.status.success()));
    assert!(Command::new(bin)
        .args([
            "verify",
            "--bundle",
            &unsigned_path.to_string_lossy(),
            "--allow-unsigned-dev",
            "--pin-sha256",
            "bad"
        ])
        .output()
        .is_ok_and(|o| !o.status.success()));
    assert!(Command::new(bin)
        .args(["keygen", "--priv"])
        .output()
        .is_ok_and(|o| !o.status.success()));
    assert!(Command::new(bin)
        .args([
            "verify",
            "--bundle",
            &tmp.join("missing.bfplug").to_string_lossy()
        ])
        .output()
        .is_ok_and(|o| !o.status.success()));

    let _ = std::fs::remove_dir_all(&tmp);
}
