use super::*;

#[test]
fn guest_defaults_and_default_native_host_stub_work() {
    let mut g = MinimalGuest;
    assert!(g.init(&PluginInitPayload::default()).is_ok());
    assert!(matches!(
        g.open_stream(&StreamMeta::default()),
        Err(PluginError::Unsupported(_))
    ));
    assert_eq!(
        match g.stream_outbound(1, b"abc") {
            Ok(v) => v,
            Err(e) => panic!("err: {e}"),
        },
        b"abc"
    );
    assert_eq!(
        match g.stream_inbound(1, b"xyz") {
            Ok(v) => v,
            Err(e) => panic!("err: {e}"),
        },
        b"xyz"
    );
    g.stream_close(1);
    assert_eq!(
        match g.filter_packet_outbound(&PacketMeta::default(), b"a") {
            Ok(v) => v,
            Err(e) => panic!("err: {e}"),
        },
        PacketAction::PassThrough
    );
    assert_eq!(
        match g.filter_packet_inbound(&PacketMeta::default(), b"a") {
            Ok(v) => v,
            Err(e) => panic!("err: {e}"),
        },
        PacketAction::PassThrough
    );
    let dial = TransportDialRequest {
        target_host: "example.org".to_string(),
        target_port: 443,
        proto: Default::default(),
        config_json: String::new(),
        secrets: BTreeMap::new(),
        timeout_ms: 100,
        allow_ipv6: false,
    };
    assert!(matches!(
        g.transport_dial(&dial),
        Err(PluginError::Unsupported(_))
    ));
    assert!(matches!(
        g.transport_send(1, b"a"),
        Err(PluginError::Unsupported(_))
    ));
    assert!(matches!(
        g.transport_recv(1, 8),
        Err(PluginError::Unsupported(_))
    ));
    assert!(matches!(
        g.transport_send_dgram(1, b"a"),
        Err(PluginError::Unsupported(_))
    ));
    assert!(matches!(
        g.transport_recv_dgram(1, 8),
        Err(PluginError::Unsupported(_))
    ));
    g.transport_close(1);
    assert!(matches!(
        g.probe_transport(&PluginProbeRequest::default()),
        Err(PluginError::Unsupported(_))
    ));
    assert_eq!(
        match g.recommend_strategy(&PluginStrategyRequest::default()) {
            Ok(v) => v,
            Err(e) => panic!("err: {e}"),
        },
        Default::default()
    );
    assert_eq!(
        match g.evaluate_policy(&PluginPolicyRequest::default()) {
            Ok(v) => v,
            Err(e) => panic!("err: {e}"),
        },
        PluginPolicyResponse::Pass
    );
    assert_eq!(
        match g.resolve_dns(&PluginDnsResolveRequest::default()) {
            Ok(v) => v,
            Err(e) => panic!("err: {e}"),
        },
        PluginDnsResolveResponse::Pass
    );
    assert_eq!(
        match g.filter_dns_response(&PluginDnsFilterRequest::default()) {
            Ok(v) => v,
            Err(e) => panic!("err: {e}"),
        },
        PluginDnsFilterResponse::Pass
    );
    assert_eq!(
        match g.run_diagnostic(&PluginDiagRequest::default()) {
            Ok(v) => v,
            Err(e) => panic!("err: {e}"),
        },
        Default::default()
    );
    assert_eq!(
        match g.advise_autotune(&PluginAutoTuneRequest::default()) {
            Ok(v) => v,
            Err(e) => panic!("err: {e}"),
        },
        Default::default()
    );
    assert_eq!(
        match g.parse_subscription(&PluginSubscriptionParseRequest::default()) {
            Ok(v) => v,
            Err(e) => panic!("err: {e}"),
        },
        Default::default()
    );
    g.observe_event(&PluginEventNotice::default());

    // Default native host stub (KV limits, random_bytes, now_ms, sleep_ms)
    Host::log(0, "noop");
    assert!(Host::now_ms() > 0);
    assert!(Host::sleep_ms(1).is_ok());
    assert_eq!(
        match Host::random_bytes(16) {
            Ok(v) => v.len(),
            Err(e) => panic!("err: {e}"),
        },
        16
    );
    assert!(Host::kv_set("k1", b"val1").is_ok());
    assert_eq!(
        match Host::kv_get("k1") {
            Ok(v) => v,
            Err(e) => panic!("err: {e}"),
        },
        Some(b"val1".to_vec())
    );
    assert!(Host::kv_del("k1").is_ok());
    assert!(Host::kv_set("", b"x").is_err());
    assert!(Host::kv_set("big", &vec![0u8; 70_000]).is_err());
    assert!(Host::dns_resolve("example.org", false).is_err());
    assert!(Host::tcp_connect("example.org", 443, 100).is_err());
    assert!(Host::udp_open("example.org", 443).is_err());
}
