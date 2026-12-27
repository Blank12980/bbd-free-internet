use super::*;

#[test]
fn host_raii_sockets_and_full_native_adapter_hooks() {
    let mock = Arc::new(FullMockHost::default());
    with_native_host(Arc::clone(&mock) as Arc<dyn PluginHostServices>, || {
        Host::log(1, "hello");
        assert_eq!(Host::now_ms(), 1_700_000_000_000);
        assert!(Host::sleep_ms(5).is_ok());
        assert_eq!(
            match Host::random_bytes(4) {
                Ok(v) => v,
                Err(e) => panic!("err: {e}"),
            },
            vec![0x42; 4]
        );
        assert!(Host::kv_set("a", b"1").is_ok());
        assert_eq!(
            match Host::kv_get("a") {
                Ok(v) => v,
                Err(e) => panic!("err: {e}"),
            },
            Some(b"1".to_vec())
        );
        assert!(Host::kv_del("a").is_ok());
        assert_eq!(
            match Host::dns_resolve("example.org", false) {
                Ok(v) => v,
                Err(e) => panic!("err: {e}"),
            },
            vec!["93.184.216.34".to_string()]
        );

        let tcp = match Host::tcp_connect("example.org", 443, 500) {
            Ok(s) => s,
            Err(e) => panic!("err: {e}"),
        };
        assert_eq!(tcp.handle(), 10);
        assert!(tcp.write_all(b"abcdefg").is_ok());
        assert_eq!(
            match tcp.read(64) {
                Ok(v) => v,
                Err(e) => panic!("err: {e}"),
            },
            b"h=10,max=64"
        );
        let tls = match tcp.upgrade_tls("example.org", 500) {
            Ok(s) => s,
            Err(e) => panic!("err: {e}"),
        };
        assert_eq!(tls.handle(), 110);
        drop(tls);

        // Same-handle upgrade & failing upgrade + zero-write error
        *mock
            .tls_same_handle
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = true;
        let tcp2 = match Host::tcp_connect("example.org", 443, 500) {
            Ok(s) => s,
            Err(e) => panic!("err: {e}"),
        };
        let tls2 = match tcp2.upgrade_tls("example.org", 500) {
            Ok(s) => s,
            Err(e) => panic!("err: {e}"),
        };
        assert_eq!(tls2.handle(), 10);
        drop(tls2);

        *mock.tls_fail.lock().unwrap_or_else(|e| e.into_inner()) = true;
        *mock
            .tcp_zero_write
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = true;
        let tcp3 = match Host::tcp_connect("example.org", 443, 500) {
            Ok(s) => s,
            Err(e) => panic!("err: {e}"),
        };
        assert!(tcp3.write_all(b"hi").is_err());
        assert!(tcp3.upgrade_tls("example.org", 500).is_err());

        let udp = match Host::udp_open("example.org", 443) {
            Ok(u) => u,
            Err(e) => panic!("err: {e}"),
        };
        assert_eq!(udp.handle(), 20);
        assert_eq!(
            match udp.send(b"ping") {
                Ok(n) => n,
                Err(e) => panic!("err: {e}"),
            },
            4
        );
        assert_eq!(
            match udp.recv(64) {
                Ok(v) => v,
                Err(e) => panic!("err: {e}"),
            },
            vec![20, 0xaa]
        );
        drop(udp);
    });
    assert!(!mock
        .closed_tcp
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .is_empty());
    assert_eq!(
        *mock.closed_udp.lock().unwrap_or_else(|e| e.into_inner()),
        vec![20]
    );

    // Full NativePluginAdapter delegation across all 11 hooks
    let adapter = NativePluginAdapter::with_host(
        FullGuest::default(),
        Arc::clone(&mock) as Arc<dyn PluginHostServices>,
    );
    let init = PluginInitPayload {
        plugin_id: "org.bootfi.sdk.test".to_string(),
        config_json: "{}".to_string(),
        secrets: BTreeMap::new(),
    };
    assert!(adapter.init(&init).is_ok());
    let mut stream = match adapter.open_stream(&StreamMeta {
        dst_port: 443,
        ..Default::default()
    }) {
        Ok(s) => s,
        Err(e) => panic!("err: {e}"),
    };
    let enc = match stream.transform_outbound(b"hi") {
        Ok(v) => v,
        Err(e) => panic!("err: {e}"),
    };
    let dec = match stream.transform_inbound(&enc) {
        Ok(v) => v,
        Err(e) => panic!("err: {e}"),
    };
    assert_eq!(dec, b"hi");
    stream.close();
    drop(stream);

    assert!(matches!(
        adapter.filter_packet_outbound(&PacketMeta::default(), b"ab"),
        Ok(PacketAction::Modified(_))
    ));
    assert!(matches!(
        adapter.filter_packet_inbound(&PacketMeta::default(), b"ab"),
        Ok(PacketAction::Modified(_))
    ));

    let dial = TransportDialRequest {
        target_host: "example.org".to_string(),
        target_port: 443,
        proto: Default::default(),
        config_json: String::new(),
        secrets: BTreeMap::new(),
        timeout_ms: 500,
        allow_ipv6: false,
    };
    let mut tcp = match adapter.dial_tcp(&dial) {
        Ok(v) => v,
        Err(e) => panic!("err: {e}"),
    };
    assert_eq!(
        match tcp.send(b"hello") {
            Ok(n) => n,
            Err(e) => panic!("err: {e}"),
        },
        5
    );
    assert_eq!(
        match tcp.recv(32) {
            Ok(v) => v,
            Err(e) => panic!("err: {e}"),
        },
        b"tcp-reply"
    );
    tcp.close();

    let mut udp = match adapter.dial_udp(&dial) {
        Ok(v) => v,
        Err(e) => panic!("err: {e}"),
    };
    assert_eq!(
        match udp.send_dgram(b"dg") {
            Ok(n) => n,
            Err(e) => panic!("err: {e}"),
        },
        2
    );
    assert_eq!(
        match udp.recv_dgram(32) {
            Ok(v) => v,
            Err(e) => panic!("err: {e}"),
        },
        b"udp-reply"
    );
    udp.close();

    assert!(
        match adapter.probe_transport(&PluginProbeRequest::default()) {
            Ok(r) => r.ok,
            Err(e) => panic!("err: {e}"),
        }
    );
    assert!(matches!(
        adapter.recommend_strategy(&PluginStrategyRequest::default()),
        Ok(r) if r.strategy_ir_hex.as_deref() == Some("v1:1000")
    ));
    assert!(matches!(
        adapter.evaluate_policy(&PluginPolicyRequest::default()),
        Ok(PluginPolicyResponse::PreferNode { .. })
    ));
    assert_eq!(
        match adapter.resolve_dns(&PluginDnsResolveRequest::default()) {
            Ok(v) => v,
            Err(e) => panic!("err: {e}"),
        },
        PluginDnsResolveResponse::BlockNxdomain
    );
    assert_eq!(
        match adapter.filter_dns_response(&PluginDnsFilterRequest::default()) {
            Ok(v) => v,
            Err(e) => panic!("err: {e}"),
        },
        PluginDnsFilterResponse::BlockNxdomain
    );
    assert_eq!(
        match adapter.run_diagnostic(&PluginDiagRequest::default()) {
            Ok(v) => v.checks.len(),
            Err(e) => panic!("err: {e}"),
        },
        1
    );
    assert!(matches!(
        adapter.advise_autotune(&PluginAutoTuneRequest::default()),
        Ok(r) if r.preferred_node_id.as_deref() == Some("n2")
    ));
    assert_eq!(
        match adapter.parse_subscription(&PluginSubscriptionParseRequest::default()) {
            Ok(v) => v.uris.len(),
            Err(e) => panic!("err: {e}"),
        },
        1
    );
    adapter.observe_event(&PluginEventNotice {
        event_kind: "connected".to_string(),
        ..Default::default()
    });

    // Capability-denied adapter (MinimalGuest declares no hooks/capabilities)
    let denied = NativePluginAdapter::new(MinimalGuest);
    assert!(matches!(
        denied.open_stream(&StreamMeta::default()),
        Err(PluginError::CapabilityDenied(_))
    ));
    assert!(matches!(
        denied.dial_tcp(&dial),
        Err(PluginError::CapabilityDenied(_))
    ));
    assert!(matches!(
        denied.dial_udp(&dial),
        Err(PluginError::CapabilityDenied(_))
    ));
    assert!(matches!(
        denied.probe_transport(&PluginProbeRequest::default()),
        Err(PluginError::CapabilityDenied(_))
    ));
    assert_eq!(
        match denied.filter_packet_outbound(&PacketMeta::default(), b"x") {
            Ok(v) => v,
            Err(e) => panic!("err: {e}"),
        },
        PacketAction::PassThrough
    );
    assert_eq!(
        match denied.filter_packet_inbound(&PacketMeta::default(), b"x") {
            Ok(v) => v,
            Err(e) => panic!("err: {e}"),
        },
        PacketAction::PassThrough
    );
    denied.observe_event(&PluginEventNotice::default());
}

#[test]
fn macro_dispatch_and_handler_helpers_work_on_host() {
    assert_eq!(abi_alloc(0), 0);
    // SAFETY: zero pointer/len is a documented no-op.
    unsafe {
        abi_dealloc(0, 0);
        assert!(borrow_guest_bytes(0, 0).is_empty());
    }
    assert_eq!(leak_bytes_packed(Vec::new()), pack_ptr_len(0, 0));

    let mut g = FullGuest::default();
    let init_bytes = match serde_json::to_vec(&PluginInitPayload {
        plugin_id: "p".to_string(),
        config_json: "{}".to_string(),
        secrets: BTreeMap::new(),
    }) {
        Ok(b) => b,
        Err(e) => panic!("err: {e}"),
    };
    assert_eq!(handle_init(&mut g, &init_bytes), 0);
    assert_eq!(handle_init(&mut g, b"{bad"), RC_ERR);
    assert_eq!(
        handle_init(&mut g, br#"{"plugin_id":"p","config_json":"fail"}"#),
        RC_ERR
    );

    assert_eq!(
        handle_stream_open(
            &mut g,
            br#"{"flow_id":1,"dst_ip":"1.1.1.1","dst_port":443}"#
        ),
        7
    );
    assert_eq!(
        handle_stream_open(&mut g, br#"{"flow_id":1,"dst_ip":"1.1.1.1","dst_port":0}"#),
        RC_UNSUPPORTED
    );
    assert_eq!(handle_stream_open(&mut g, b"bad"), RC_ERR);

    assert_eq!(
        handle_transport_dial(&mut g, br#"{"target_host":"a","target_port":443}"#),
        9
    );
    assert_eq!(
        handle_transport_dial(&mut g, br#"{"target_host":"a","target_port":0}"#),
        RC_UNSUPPORTED
    );
    assert_eq!(handle_transport_dial(&mut g, b"bad"), RC_ERR);

    // Packet handler: bad JSON, error, drop, passthrough
    assert_eq!(handle_packet(&mut g, true, b"bad", b"x"), i64::from(RC_ERR));
    g.drop_packet = true;
    assert_eq!(handle_packet(&mut g, true, b"{}", b"x"), i64::from(RC_DROP));
    assert_eq!(
        handle_packet(&mut g, false, b"{}", b"x"),
        i64::from(RC_DROP)
    );
    g.fail_hook = true;
    assert_eq!(handle_packet(&mut g, true, b"{}", b"x"), i64::from(RC_ERR));
    g.fail_hook = false;

    let mut min = MinimalGuest;
    assert_eq!(
        handle_packet(&mut min, true, b"{}", b"x"),
        i64::from(RC_PASSTHROUGH)
    );

    // dispatch_invoke for all 9 opcodes + unknown + bad JSON + unsupported error
    let ops_and_payloads: &[(i32, &[u8])] = &[
        (OP_TRANSPORT_PROBE, b"{}"),
        (OP_STRATEGY_RECOMMEND, b"{}"),
        (OP_POLICY_EVALUATE, b"{}"),
        (OP_DNS_RESOLVE, br#"{"qname":"a.org","qtype":1}"#),
        (
            OP_DNS_FILTER_RESPONSE,
            br#"{"qname":"a.org","qtype":1,"wire_response_b64":""}"#,
        ),
        (OP_DIAGNOSTIC_PROBE, b"{}"),
        (OP_AUTOTUNE_ADVISE, b"{}"),
        (OP_SUBSCRIPTION_PARSE, br#"{"raw_content":"x"}"#),
        (
            OP_EVENT_OBSERVE,
            br#"{"timestamp_ms":1,"session_id":1,"network_generation":1,"policy_version":1,"event_kind":"ev"}"#,
        ),
    ];
    for (op, raw) in ops_and_payloads {
        let out = match dispatch_invoke(&mut g, *op, raw) {
            Ok(v) => v,
            Err(rc) => panic!("op {op} failed with rc={rc}"),
        };
        assert!(!out.is_empty());
    }
    assert_eq!(dispatch_invoke(&mut g, 999, b"{}"), Err(RC_UNSUPPORTED));
    assert_eq!(
        dispatch_invoke(&mut g, OP_STRATEGY_RECOMMEND, b"{bad"),
        Err(RC_ERR)
    );
    g.fail_hook = true;
    assert_eq!(
        dispatch_invoke(&mut g, OP_TRANSPORT_PROBE, b"{}"),
        Err(RC_UNSUPPORTED)
    );
}
