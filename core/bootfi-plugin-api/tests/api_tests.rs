use bootfi_plugin_api::{
    canonical_manifest_json, is_valid_tls_import_caps, pack_ptr_len,
    required_capability_for_import, unpack_ptr_len, validate_manifest, validate_plugin_config_json,
    validate_plugin_id, BootfiPlugin, PacketAction, PacketDirection, PacketLayer, PacketMeta,
    PacketProto, PluginAutoTuneRequest, PluginCapability, PluginConfigFieldSchema,
    PluginDiagRequest, PluginDnsFilterRequest, PluginDnsFilterResponse, PluginDnsResolveRequest,
    PluginDnsResolveResponse, PluginError, PluginEventNotice, PluginFieldType, PluginHookKind,
    PluginHostServices, PluginInitPayload, PluginManifest, PluginNetworkScope, PluginPolicyRequest,
    PluginPolicyResponse, PluginProbeRequest, PluginResourceLimits, PluginSecretValue,
    PluginStrategyRequest, PluginStreamInstance, PluginSubscriptionParseRequest,
    PluginTransportDatagram, PluginTransportStream, StreamMeta, TransportDialRequest,
    DEFAULT_PLUGIN_FUEL_PER_CALL, DEFAULT_PLUGIN_MAX_SOCKETS, DEFAULT_PLUGIN_MEMORY_BYTES,
    DEFAULT_PLUGIN_TIMEOUT_MS, HOST_DNS_RESOLVE, HOST_KV_DEL, HOST_KV_GET, HOST_KV_SET, HOST_LOG,
    HOST_MODULE, HOST_NOW_MS, HOST_RANDOM_BYTES, HOST_SLEEP_MS, HOST_TCP_CLOSE, HOST_TCP_CONNECT,
    HOST_TCP_READ, HOST_TCP_WRITE, HOST_TLS_CONNECT, HOST_UDP_CLOSE, HOST_UDP_OPEN, HOST_UDP_RECV,
    HOST_UDP_SEND, MAX_PLUGIN_FUEL_PER_CALL, MAX_PLUGIN_MAX_SOCKETS, MAX_PLUGIN_MEMORY_BYTES,
    MAX_PLUGIN_TIMEOUT_MS, MIN_PLUGIN_MEMORY_BYTES, PLUGIN_ABI_VERSION, PLUGIN_BUNDLE_FORMAT,
    RC_ERR,
};
use std::collections::BTreeMap;

struct DummyHost;
impl PluginHostServices for DummyHost {}

struct DummyStream;
impl PluginStreamInstance for DummyStream {
    fn transform_outbound(&mut self, data: &[u8]) -> Result<Vec<u8>, PluginError> {
        Ok(data.to_vec())
    }
    fn transform_inbound(&mut self, data: &[u8]) -> Result<Vec<u8>, PluginError> {
        Ok(data.to_vec())
    }
}

struct DummyTcp;
impl PluginTransportStream for DummyTcp {
    fn send(&mut self, data: &[u8]) -> Result<usize, PluginError> {
        Ok(data.len())
    }
    fn recv(&mut self, _max_len: usize) -> Result<Vec<u8>, PluginError> {
        Ok(Vec::new())
    }
}

struct DummyUdp;
impl PluginTransportDatagram for DummyUdp {
    fn send_dgram(&mut self, data: &[u8]) -> Result<usize, PluginError> {
        Ok(data.len())
    }
    fn recv_dgram(&mut self, _max_len: usize) -> Result<Vec<u8>, PluginError> {
        Ok(Vec::new())
    }
}

struct DummyPlugin(PluginManifest);
impl BootfiPlugin for DummyPlugin {
    fn manifest(&self) -> &PluginManifest {
        &self.0
    }
}

fn valid_manifest() -> PluginManifest {
    PluginManifest {
        format: PLUGIN_BUNDLE_FORMAT.to_string(),
        abi_version: PLUGIN_ABI_VERSION,
        id: "org.bootfi.test-plugin_1".to_string(),
        name: "Test Plugin".to_string(),
        version: "1.0.0".to_string(),
        author: "BootFI".to_string(),
        description: "Test description".to_string(),
        license: "Apache-2.0".to_string(),
        homepage: Some("https://example.org/plugin".to_string()),
        capabilities: vec![PluginCapability::PacketFilter, PluginCapability::Log],
        hooks: vec![PluginHookKind::PacketFilter],
        config_schema: vec![PluginConfigFieldSchema {
            key: "mode".to_string(),
            label: "Mode".to_string(),
            description: "Operating mode".to_string(),
            field_type: PluginFieldType::Enum,
            required: false,
            default_value: Some("fast".to_string()),
            enum_options: vec!["fast".to_string(), "safe".to_string()],
        }],
        network_scope: PluginNetworkScope {
            allowed_hosts: vec!["*.example.org".to_string()],
            allowed_ports: vec![443],
            allow_ipv6: false,
        },
        limits: PluginResourceLimits::default(),
        min_core_version: Some("1.6.0".to_string()),
        wasm_sha256_hex: "a".repeat(64),
    }
}

#[test]
fn abi_packing_and_import_capability_mapping_cover_all_hostcalls() {
    let packed = pack_ptr_len(0x1234_5678, 0x0000_00ab);
    assert_eq!(unpack_ptr_len(packed), Ok((0x1234_5678, 0x0000_00ab)));
    assert_eq!(unpack_ptr_len(RC_ERR as i64), Err(RC_ERR));

    let cases = [
        (HOST_LOG, Some(PluginCapability::Log)),
        (HOST_NOW_MS, Some(PluginCapability::Clock)),
        (HOST_SLEEP_MS, Some(PluginCapability::Clock)),
        (HOST_RANDOM_BYTES, Some(PluginCapability::CryptoRandom)),
        (HOST_KV_GET, Some(PluginCapability::KvState)),
        (HOST_KV_SET, Some(PluginCapability::KvState)),
        (HOST_KV_DEL, Some(PluginCapability::KvState)),
        (HOST_DNS_RESOLVE, Some(PluginCapability::DnsResolve)),
        (HOST_TCP_CONNECT, Some(PluginCapability::NetTcp)),
        (HOST_TCP_READ, Some(PluginCapability::NetTcp)),
        (HOST_TCP_WRITE, Some(PluginCapability::NetTcp)),
        (HOST_TCP_CLOSE, Some(PluginCapability::NetTcp)),
        (HOST_TLS_CONNECT, Some(PluginCapability::NetTls)),
        (HOST_UDP_OPEN, Some(PluginCapability::NetUdp)),
        (HOST_UDP_SEND, Some(PluginCapability::NetUdp)),
        (HOST_UDP_RECV, Some(PluginCapability::NetUdp)),
        (HOST_UDP_CLOSE, Some(PluginCapability::NetUdp)),
        ("unknown_import", None),
    ];
    for (imp, expected) in cases {
        assert_eq!(required_capability_for_import(HOST_MODULE, imp), expected);
    }
    assert_eq!(required_capability_for_import("env", HOST_LOG), None);
    assert!(is_valid_tls_import_caps(true, false));
    assert!(is_valid_tls_import_caps(false, true));
    assert!(!is_valid_tls_import_caps(false, false));
}

#[test]
fn manifest_limits_id_validation_and_canonical_json() {
    let def = PluginResourceLimits::default();
    assert_eq!(def.max_memory_bytes, DEFAULT_PLUGIN_MEMORY_BYTES);
    assert_eq!(def.fuel_per_call, DEFAULT_PLUGIN_FUEL_PER_CALL);
    assert_eq!(def.call_timeout_ms, DEFAULT_PLUGIN_TIMEOUT_MS);
    assert_eq!(def.max_concurrent_sockets, DEFAULT_PLUGIN_MAX_SOCKETS);

    let low = PluginResourceLimits {
        max_memory_bytes: 1,
        fuel_per_call: 1,
        call_timeout_ms: 1,
        max_concurrent_sockets: 0,
    }
    .clamped();
    assert_eq!(low.max_memory_bytes, MIN_PLUGIN_MEMORY_BYTES);
    assert_eq!(low.fuel_per_call, 10_000);
    assert_eq!(low.call_timeout_ms, 100);
    assert_eq!(low.max_concurrent_sockets, 1);

    let high = PluginResourceLimits {
        max_memory_bytes: u32::MAX,
        fuel_per_call: u64::MAX,
        call_timeout_ms: u32::MAX,
        max_concurrent_sockets: u16::MAX,
    }
    .clamped();
    assert_eq!(high.max_memory_bytes, MAX_PLUGIN_MEMORY_BYTES);
    assert_eq!(high.fuel_per_call, MAX_PLUGIN_FUEL_PER_CALL);
    assert_eq!(high.call_timeout_ms, MAX_PLUGIN_TIMEOUT_MS);
    assert_eq!(high.max_concurrent_sockets, MAX_PLUGIN_MAX_SOCKETS);

    // Every hook maps to its matching capability
    let hook_caps = [
        (PluginHookKind::TransportTcp, PluginCapability::TransportTcp),
        (PluginHookKind::TransportUdp, PluginCapability::TransportUdp),
        (
            PluginHookKind::StreamTransform,
            PluginCapability::StreamTransform,
        ),
        (PluginHookKind::PacketFilter, PluginCapability::PacketFilter),
        (
            PluginHookKind::StrategyProvider,
            PluginCapability::StrategyProvider,
        ),
        (PluginHookKind::PolicyHook, PluginCapability::PolicyHook),
        (PluginHookKind::DnsHook, PluginCapability::DnsHook),
        (
            PluginHookKind::DiagnosticProbe,
            PluginCapability::DiagnosticProbe,
        ),
        (
            PluginHookKind::AutoTuneAdvisor,
            PluginCapability::AutoTuneAdvisor,
        ),
        (
            PluginHookKind::SubscriptionParser,
            PluginCapability::SubscriptionParser,
        ),
        (
            PluginHookKind::EventObserver,
            PluginCapability::EventObserver,
        ),
    ];
    for (hook, cap) in hook_caps {
        assert_eq!(hook.required_capability(), cap);
    }

    assert!(validate_plugin_id("org.bootfi.ok-1_2"));
    assert!(!validate_plugin_id("a"));
    assert!(!validate_plugin_id(&"a".repeat(65)));
    assert!(!validate_plugin_id("org..evil"));
    assert!(!validate_plugin_id(".leading"));
    assert!(!validate_plugin_id("UpperCase"));
    assert!(!validate_plugin_id("bad/path"));

    let m = valid_manifest();
    assert!(m.has_hook(PluginHookKind::PacketFilter));
    assert!(!m.has_hook(PluginHookKind::DnsHook));
    assert!(validate_manifest(&m).is_ok());

    let canonical = match canonical_manifest_json(&m) {
        Ok(s) => s,
        Err(e) => panic!("canonical_manifest_json failed: {e}"),
    };
    assert!(canonical.starts_with('{'));
    assert!(canonical.find("\"abi_version\"").is_some());
    assert!(canonical.find("\"abi_version\"") < canonical.find("\"wasm_sha256_hex\""));
    let roundtrip: PluginManifest = match serde_json::from_str(&canonical) {
        Ok(v) => v,
        Err(e) => panic!("manifest roundtrip failed: {e}"),
    };
    assert_eq!(roundtrip, m);

    // Exhaustive validate_manifest failure branches
    let mutate_err = |f: fn(&mut PluginManifest)| {
        let mut bad = valid_manifest();
        f(&mut bad);
        assert!(validate_manifest(&bad).is_err());
    };
    mutate_err(|b| b.format = "wrong/v0".to_string());
    mutate_err(|b| b.abi_version = 99);
    mutate_err(|b| b.id = "BAD".to_string());
    mutate_err(|b| b.name = "  ".to_string());
    mutate_err(|b| b.name = "a\nb".to_string());
    mutate_err(|b| b.version = "".to_string());
    mutate_err(|b| b.description = "x".repeat(2049));
    mutate_err(|b| b.author = "a\x07".to_string());
    mutate_err(|b| b.license = "x".repeat(65));
    mutate_err(|b| b.homepage = Some("http://insecure.example".to_string()));
    mutate_err(|b| b.homepage = Some("https://bad space.example".to_string()));
    mutate_err(|b| b.min_core_version = Some("no_dot".to_string()));
    mutate_err(|b| b.wasm_sha256_hex = "nothex".to_string());
    mutate_err(|b| b.hooks.push(PluginHookKind::DnsHook));
    mutate_err(|b| b.config_schema[0].key = "bad key".to_string());
    mutate_err(|b| {
        let dup = b.config_schema[0].clone();
        b.config_schema.push(dup);
    });
    mutate_err(|b| b.config_schema[0].label = "".to_string());
    mutate_err(|b| b.config_schema[0].description = "x".repeat(513));
    mutate_err(|b| b.config_schema[0].default_value = Some("x".repeat(513)));
    mutate_err(|b| b.config_schema[0].enum_options = vec!["".to_string()]);
    mutate_err(|b| b.config_schema[0].enum_options.clear());
    mutate_err(|b| b.config_schema[0].default_value = Some("missing".to_string()));
    mutate_err(|b| b.network_scope.allowed_hosts = vec!["evil.com/path".to_string()]);
    mutate_err(|b| b.network_scope.allowed_ports = vec![0]);
    mutate_err(|b| b.limits.max_memory_bytes = 1024);
    mutate_err(|b| b.limits.fuel_per_call = 10);
    mutate_err(|b| b.limits.call_timeout_ms = 5);
    mutate_err(|b| b.limits.max_concurrent_sockets = 0);

    // Config JSON validation
    assert!(validate_plugin_config_json("   ", 64, 3).is_ok());
    assert!(validate_plugin_config_json(r#"{"a":{"b":1}}"#, 64, 3).is_ok());
    assert!(validate_plugin_config_json("[]", 64, 3).is_err());
    assert!(validate_plugin_config_json("{bad", 64, 3).is_err());
    assert!(validate_plugin_config_json(r#"{"a":"1234567890"}"#, 8, 3).is_err());
    assert!(validate_plugin_config_json(r#"{"a":{"b":{"c":[1]}}}"#, 128, 3).is_err());
}

#[test]
fn default_trait_methods_secrets_redaction_and_errors() {
    let host = DummyHost;
    host.log(1, "hello");
    assert_eq!(host.now_ms(), 0);
    assert!(host.sleep_ms(1).is_ok());
    assert!(matches!(
        host.random_bytes(8),
        Err(PluginError::CapabilityDenied(_))
    ));
    assert!(matches!(
        host.kv_get("k"),
        Err(PluginError::CapabilityDenied(_))
    ));
    assert!(matches!(
        host.kv_set("k", b"v"),
        Err(PluginError::CapabilityDenied(_))
    ));
    assert!(matches!(
        host.kv_del("k"),
        Err(PluginError::CapabilityDenied(_))
    ));
    assert!(matches!(
        host.dns_resolve("example.org", false),
        Err(PluginError::CapabilityDenied(_))
    ));
    assert!(matches!(
        host.tcp_connect("example.org", 443, 100),
        Err(PluginError::CapabilityDenied(_))
    ));
    assert!(matches!(
        host.tls_connect(1, "example.org", 100),
        Err(PluginError::CapabilityDenied(_))
    ));
    assert!(matches!(
        host.tcp_read(1, 16),
        Err(PluginError::CapabilityDenied(_))
    ));
    assert!(matches!(
        host.tcp_write(1, b"hi"),
        Err(PluginError::CapabilityDenied(_))
    ));
    host.tcp_close(1);
    assert!(matches!(
        host.udp_open("example.org", 443),
        Err(PluginError::CapabilityDenied(_))
    ));
    assert!(matches!(
        host.udp_send(1, b"hi"),
        Err(PluginError::CapabilityDenied(_))
    ));
    assert!(matches!(
        host.udp_recv(1, 16),
        Err(PluginError::CapabilityDenied(_))
    ));
    host.udp_close(1);

    let mut st = DummyStream;
    st.close();
    let mut tcp = DummyTcp;
    tcp.close();
    let mut udp = DummyUdp;
    udp.close();

    // Secret redaction in Debug
    let secret = PluginSecretValue::new("super-secret-token");
    assert_eq!(secret.expose(), "super-secret-token");
    assert_eq!(format!("{secret:?}"), "[REDACTED]");

    let mut secrets = BTreeMap::new();
    secrets.insert("k".to_string(), secret);
    let init = PluginInitPayload {
        plugin_id: "org.bootfi.test".to_string(),
        config_json: "{}".to_string(),
        secrets: secrets.clone(),
    };
    assert_eq!(init.secret("k"), Some("super-secret-token"));
    assert!(!format!("{init:?}").contains("super-secret-token"));

    let dial = TransportDialRequest {
        target_host: "example.org".to_string(),
        target_port: 443,
        proto: PacketProto::Tcp,
        config_json: "{}".to_string(),
        secrets: secrets.clone(),
        timeout_ms: 500,
        allow_ipv6: false,
    };
    assert_eq!(dial.secret("k"), Some("super-secret-token"));
    assert!(!format!("{dial:?}").contains("super-secret-token"));

    let probe = PluginProbeRequest {
        config_json: "{}".to_string(),
        secrets,
        timeout_ms: 500,
        allow_ipv6: true,
    };
    assert!(!format!("{probe:?}").contains("super-secret-token"));

    // BootfiPlugin defaults
    let plugin = DummyPlugin(valid_manifest());
    assert!(plugin.init(&init).is_ok());
    assert!(matches!(
        plugin.open_stream(&StreamMeta::default()),
        Err(PluginError::Unsupported(_))
    ));
    let meta = PacketMeta {
        direction: PacketDirection::Outbound,
        proto: PacketProto::Udp,
        layer: PacketLayer::UdpDatagram,
        ..Default::default()
    };
    assert_eq!(
        match plugin.filter_packet_outbound(&meta, b"x") {
            Ok(a) => a,
            Err(e) => panic!("unexpected err: {e}"),
        },
        PacketAction::PassThrough
    );
    assert_eq!(
        match plugin.filter_packet_inbound(&meta, b"x") {
            Ok(a) => a,
            Err(e) => panic!("unexpected err: {e}"),
        },
        PacketAction::PassThrough
    );
    assert!(matches!(
        plugin.dial_tcp(&dial),
        Err(PluginError::Unsupported(_))
    ));
    assert!(matches!(
        plugin.dial_udp(&dial),
        Err(PluginError::Unsupported(_))
    ));
    assert!(matches!(
        plugin.probe_transport(&probe),
        Err(PluginError::Unsupported(_))
    ));
    assert_eq!(
        match plugin.recommend_strategy(&PluginStrategyRequest::default()) {
            Ok(v) => v,
            Err(e) => panic!("err: {e}"),
        },
        Default::default()
    );
    assert_eq!(
        match plugin.evaluate_policy(&PluginPolicyRequest::default()) {
            Ok(v) => v,
            Err(e) => panic!("err: {e}"),
        },
        PluginPolicyResponse::Pass
    );
    assert_eq!(
        match plugin.resolve_dns(&PluginDnsResolveRequest::default()) {
            Ok(v) => v,
            Err(e) => panic!("err: {e}"),
        },
        PluginDnsResolveResponse::Pass
    );
    assert_eq!(
        match plugin.filter_dns_response(&PluginDnsFilterRequest::default()) {
            Ok(v) => v,
            Err(e) => panic!("err: {e}"),
        },
        PluginDnsFilterResponse::Pass
    );
    assert_eq!(
        match plugin.run_diagnostic(&PluginDiagRequest::default()) {
            Ok(v) => v,
            Err(e) => panic!("err: {e}"),
        },
        Default::default()
    );
    assert_eq!(
        match plugin.advise_autotune(&PluginAutoTuneRequest::default()) {
            Ok(v) => v,
            Err(e) => panic!("err: {e}"),
        },
        Default::default()
    );
    let sub_req: PluginSubscriptionParseRequest =
        match serde_json::from_str(r#"{"raw_content":"a"}"#) {
            Ok(v) => v,
            Err(e) => panic!("sub deserialize failed: {e}"),
        };
    assert_eq!(sub_req.max_entries, 128);
    assert_eq!(
        match plugin.parse_subscription(&sub_req) {
            Ok(v) => v,
            Err(e) => panic!("err: {e}"),
        },
        Default::default()
    );
    plugin.observe_event(&PluginEventNotice::default());

    // Error Display coverage
    let errs = [
        PluginError::InvalidManifest("a".into()),
        PluginError::InvalidId("b".into()),
        PluginError::InvalidBundle("c".into()),
        PluginError::Untrusted("d".into()),
        PluginError::SignatureInvalid("e".into()),
        PluginError::CapabilityDenied("f".into()),
        PluginError::ScopeDenied("g".into()),
        PluginError::SsrfBlocked("h".into()),
        PluginError::WasmCompile("i".into()),
        PluginError::WasmTrap("j".into()),
        PluginError::AbiMismatch("k".into()),
        PluginError::ResourceLimit("l".into()),
        PluginError::Timeout("m".into()),
        PluginError::NotFound("n".into()),
        PluginError::Io("o".into()),
        PluginError::WouldBlock,
        PluginError::Protocol("p".into()),
        PluginError::Unsupported("q".into()),
        PluginError::Config("r".into()),
    ];
    for e in errs {
        assert!(!e.to_string().is_empty());
    }
}
