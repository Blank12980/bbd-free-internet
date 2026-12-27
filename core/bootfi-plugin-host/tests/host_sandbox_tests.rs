use bootfi_plugin_api::{
    BootfiPlugin, PacketAction, PacketMeta, PluginCapability, PluginHookKind, PluginManifest,
    PluginNetworkScope, PluginResourceLimits, PluginTrustPolicy, PluginTrustStatus,
    PLUGIN_ABI_VERSION, PLUGIN_BUNDLE_FORMAT,
};
use bootfi_plugin_host::{
    compute_bundle_sha256_hex, generate_ed25519_keypair, inspect_plugin_bundle,
    pack_unsigned_plugin_bundle, sign_plugin_bundle, validate_host_port_against_scope,
    verify_plugin_bundle, CompiledWasmPlugin, DefaultPluginNetBridge, WasmPluginRuntime,
};
use std::sync::Arc;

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

/// Builds a valid minimal ABI v1 `.wasm` module exporting:
/// - `memory` (2..4 pages)
/// - `bf_abi_version() -> 1`
/// - `bf_alloc(len) -> bump ptr`
/// - `bf_dealloc(ptr, len)` (no-op)
/// - `bf_packet_outbound(meta_ptr, meta_len, pkt_ptr, pkt_len) -> packed (out_ptr, pkt_len)` (XOR 0x5A)
/// - `bf_packet_inbound(meta_ptr, meta_len, pkt_ptr, pkt_len) -> packed (out_ptr, pkt_len)` (XOR 0x5A)
fn build_minimal_abi_v1_wasm(declare_unauthorized_import: bool, infinite_loop: bool) -> Vec<u8> {
    let mut wasm = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];

    // Types:
    // 0: () -> i32
    // 1: (i32) -> i32
    // 2: (i32, i32) -> ()
    // 3: (i32, i32, i32, i32) -> i64
    let mut types = vec![4];
    types.extend_from_slice(&[0x60, 0, 1, 0x7f]);
    types.extend_from_slice(&[0x60, 1, 0x7f, 1, 0x7f]);
    types.extend_from_slice(&[0x60, 2, 0x7f, 0x7f, 0]);
    types.extend_from_slice(&[0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7e]);
    push_section(&mut wasm, 1, &types);

    if declare_unauthorized_import {
        let mut imp = vec![1];
        push_name(&mut imp, "bootfi_host");
        push_name(&mut imp, "host_net_tcp_connect");
        imp.extend_from_slice(&[0x00, 0x01]); // func type 1 (placeholder)
        push_section(&mut wasm, 2, &imp);
    }

    // Functions: abi_version(t0), alloc(t1), dealloc(t2), packet_xor(t3)
    push_section(&mut wasm, 3, &[4, 0, 1, 2, 3]);
    // Memory: min 2 pages, max 4 pages
    push_section(&mut wasm, 5, &[1, 0x01, 0x02, 0x04]);
    // Global 0: mutable i32 bump = 1024
    push_section(&mut wasm, 6, &[1, 0x7f, 0x01, 0x41, 0x80, 0x08, 0x0b]);

    let base_fn_idx = u8::from(declare_unauthorized_import);
    let mut exp = vec![6];
    push_name(&mut exp, "memory");
    exp.extend_from_slice(&[0x02, 0x00]);
    push_name(&mut exp, "bf_abi_version");
    exp.extend_from_slice(&[0x00, base_fn_idx]);
    push_name(&mut exp, "bf_alloc");
    exp.extend_from_slice(&[0x00, base_fn_idx + 1]);
    push_name(&mut exp, "bf_dealloc");
    exp.extend_from_slice(&[0x00, base_fn_idx + 2]);
    push_name(&mut exp, "bf_packet_outbound");
    exp.extend_from_slice(&[0x00, base_fn_idx + 3]);
    push_name(&mut exp, "bf_packet_inbound");
    exp.extend_from_slice(&[0x00, base_fn_idx + 3]);
    push_section(&mut wasm, 7, &exp);

    // Body 0: bf_abi_version -> 1
    let b0 = vec![0x00, 0x41, 0x01, 0x0b];
    // Body 1: bf_alloc(len) -> old bump; bump += len (wrap inside page 1)
    let b1 = vec![
        1, 1, 0x7f, // local 1 = ptr
        0x23, 0x00, // global.get 0
        0x21, 0x01, // local.set 1
        0x23, 0x00, // global.get 0
        0x20, 0x00, // local.get 0
        0x6a, // i32.add
        0x24, 0x00, // global.set 0
        0x20, 0x01, // local.get 1
        0x0b,
    ];
    // Body 2: bf_dealloc (no-op)
    let b2 = vec![0x00, 0x0b];
    // Body 3: bf_packet_outbound/inbound(mptr, mlen, pptr, plen)
    let b3 = if infinite_loop {
        vec![0x00, 0x03, 0x40, 0x0c, 0x00, 0x0b, 0x42, 0x00, 0x0b]
    } else {
        vec![
            1, 2, 0x7f, // local 4 = out_ptr, local 5 = i
            // out_ptr = 65536
            0x41, 0x80, 0x80, 0x04, 0x21, 0x04, // block $exit; loop $top
            0x02, 0x40, 0x03, 0x40, 0x20, 0x05, 0x20, 0x03, 0x4f, // i >= plen
            0x0d, 0x01, // br_if $exit
            // store8(out_ptr + i, load8_u(pptr + i) ^ 0x5a)
            0x20, 0x04, 0x20, 0x05, 0x6a, 0x20, 0x02, 0x20, 0x05, 0x6a, 0x2d, 0x00, 0x00, 0x41,
            0xda, 0x00, // 0x5a signed LEB128
            0x73, // xor
            0x3a, 0x00, 0x00, // i += 1
            0x20, 0x05, 0x41, 0x01, 0x6a, 0x21, 0x05, 0x0c, 0x00, 0x0b, 0x0b,
            // return ((out_ptr as u64) << 32) | (plen as u64)
            0x20, 0x04, 0xad, // i64.extend_i32_u
            0x42, 0x20, 0x86, // shl 32
            0x20, 0x03, 0xad, // i64.extend_i32_u
            0x84, // i64.or
            0x0b,
        ]
    };

    let mut code = vec![4];
    for body in [b0, b1, b2, b3] {
        push_uleb(&mut code, body.len());
        code.extend_from_slice(&body);
    }
    push_section(&mut wasm, 10, &code);
    wasm
}

fn sample_manifest() -> PluginManifest {
    PluginManifest {
        format: PLUGIN_BUNDLE_FORMAT.to_string(),
        abi_version: PLUGIN_ABI_VERSION,
        id: "org.bootfi.test.xor".to_string(),
        name: "Test XOR".to_string(),
        version: "1.0.0".to_string(),
        author: "BootFI".to_string(),
        description: "Test plugin".to_string(),
        license: "Apache-2.0".to_string(),
        homepage: None,
        capabilities: vec![PluginCapability::PacketFilter],
        hooks: vec![PluginHookKind::PacketFilter],
        config_schema: Vec::new(),
        network_scope: PluginNetworkScope {
            allowed_hosts: vec!["*.allowed.example".to_string()],
            allowed_ports: vec![443],
            allow_ipv6: false,
        },
        limits: PluginResourceLimits {
            max_memory_bytes: 2 * 1024 * 1024,
            fuel_per_call: 50_000,
            call_timeout_ms: 1000,
            max_concurrent_sockets: 2,
        },
        min_core_version: None,
        wasm_sha256_hex: String::new(),
    }
}

#[test]
fn signed_bundle_executes_in_wasmi_sandbox_and_rejects_tampering() {
    let wasm = build_minimal_abi_v1_wasm(false, false);
    let (pkcs8, pub_hex) = match generate_ed25519_keypair() {
        Ok(k) => k,
        Err(e) => panic!("keygen failed: {e}"),
    };
    let bundle = match sign_plugin_bundle(sample_manifest(), &wasm, &pkcs8) {
        Ok(b) => b,
        Err(e) => panic!("sign failed: {e}"),
    };
    let trust = PluginTrustPolicy {
        allow_unsigned_dev: false,
        trusted_signer_pubkeys_hex: vec![pub_hex],
        pinned_dev_sha256_hex: Vec::new(),
    };
    let report = inspect_plugin_bundle(&bundle, &trust);
    assert!(report.ok, "inspect failed: {:?}", report.error);
    assert!(matches!(
        report.trust_status,
        PluginTrustStatus::VerifiedSigned { .. }
    ));

    let verified = match verify_plugin_bundle(&bundle, &trust) {
        Ok(v) => v,
        Err(e) => panic!("verify failed: {e}"),
    };
    let compiled =
        match CompiledWasmPlugin::compile(verified, Arc::new(DefaultPluginNetBridge::default())) {
            Ok(c) => Arc::new(c),
            Err(e) => panic!("compile failed: {e}"),
        };
    let runtime = WasmPluginRuntime::new(compiled);
    let encoded = match runtime.filter_packet_outbound(&PacketMeta::default(), b"bootfi") {
        Ok(PacketAction::Modified(v)) => v,
        other => panic!("unexpected outbound result: {other:?}"),
    };
    assert_eq!(
        encoded,
        b"bootfi".iter().map(|b| b ^ 0x5A).collect::<Vec<u8>>()
    );
    let decoded = match runtime.filter_packet_inbound(&PacketMeta::default(), &encoded) {
        Ok(PacketAction::Modified(v)) => v,
        other => panic!("unexpected inbound result: {other:?}"),
    };
    assert_eq!(decoded, b"bootfi");

    // Tamper manifest capability without re-signing -> MUST fail verification!
    let mut tampered = bundle.clone();
    tampered
        .manifest
        .capabilities
        .push(PluginCapability::NetTcp);
    assert!(verify_plugin_bundle(&tampered, &trust).is_err());
}

#[test]
fn unsigned_dev_pinning_unauthorized_imports_fuel_and_ssrf_are_enforced() {
    let wasm = build_minimal_abi_v1_wasm(false, false);
    let unsigned = match pack_unsigned_plugin_bundle(sample_manifest(), &wasm) {
        Ok(b) => b,
        Err(e) => panic!("pack unsigned failed: {e}"),
    };
    let strict_trust = PluginTrustPolicy::default();
    assert!(verify_plugin_bundle(&unsigned, &strict_trust).is_err());

    let pin = match compute_bundle_sha256_hex(&unsigned) {
        Ok(h) => h,
        Err(e) => panic!("hash failed: {e}"),
    };
    let dev_trust = PluginTrustPolicy {
        allow_unsigned_dev: true,
        trusted_signer_pubkeys_hex: Vec::new(),
        pinned_dev_sha256_hex: vec![pin],
    };
    let verified_dev = match verify_plugin_bundle(&unsigned, &dev_trust) {
        Ok(v) => v,
        Err(e) => panic!("pinned dev verify failed: {e}"),
    };
    assert!(matches!(
        verified_dev.trust_status,
        PluginTrustStatus::UnsignedDevPinned { .. }
    ));

    // Unauthorized import MUST be rejected during compilation.
    let bad_imp_wasm = build_minimal_abi_v1_wasm(true, false);
    let bad_bundle = match pack_unsigned_plugin_bundle(sample_manifest(), &bad_imp_wasm) {
        Ok(b) => b,
        Err(e) => panic!("pack bad failed: {e}"),
    };
    let bad_pin = match compute_bundle_sha256_hex(&bad_bundle) {
        Ok(h) => h,
        Err(e) => panic!("hash bad failed: {e}"),
    };
    let bad_trust = PluginTrustPolicy {
        allow_unsigned_dev: true,
        trusted_signer_pubkeys_hex: Vec::new(),
        pinned_dev_sha256_hex: vec![bad_pin],
    };
    let report = inspect_plugin_bundle(&bad_bundle, &bad_trust);
    assert!(!report.ok);
    assert!(report.error.as_deref().unwrap_or("").contains("capability"));

    // Infinite loop MUST trap via fuel exhaustion.
    let loop_wasm = build_minimal_abi_v1_wasm(false, true);
    let loop_bundle = match pack_unsigned_plugin_bundle(sample_manifest(), &loop_wasm) {
        Ok(b) => b,
        Err(e) => panic!("pack loop failed: {e}"),
    };
    let loop_pin = match compute_bundle_sha256_hex(&loop_bundle) {
        Ok(h) => h,
        Err(e) => panic!("hash loop failed: {e}"),
    };
    let loop_trust = PluginTrustPolicy {
        allow_unsigned_dev: true,
        trusted_signer_pubkeys_hex: Vec::new(),
        pinned_dev_sha256_hex: vec![loop_pin],
    };
    let verified_loop = match verify_plugin_bundle(&loop_bundle, &loop_trust) {
        Ok(v) => v,
        Err(e) => panic!("verify loop failed: {e}"),
    };
    let compiled_loop = match CompiledWasmPlugin::compile(
        verified_loop,
        Arc::new(DefaultPluginNetBridge::default()),
    ) {
        Ok(c) => Arc::new(c),
        Err(e) => panic!("compile loop failed: {e}"),
    };
    let loop_rt = WasmPluginRuntime::new(compiled_loop);
    assert!(loop_rt
        .filter_packet_outbound(&PacketMeta::default(), b"hi")
        .is_err());

    // Network scope & SSRF validation.
    let scope = sample_manifest().network_scope;
    assert!(validate_host_port_against_scope(&scope, "api.allowed.example", 443, false).is_ok());
    assert!(validate_host_port_against_scope(&scope, "evil.example", 443, false).is_err());
    assert!(validate_host_port_against_scope(&scope, "api.allowed.example", 80, false).is_err());
    let wildcard_scope = PluginNetworkScope {
        allowed_hosts: vec!["*".to_string()],
        allowed_ports: Vec::new(),
        allow_ipv6: false,
    };
    assert!(validate_host_port_against_scope(&wildcard_scope, "127.0.0.1", 443, false).is_err());
    assert!(validate_host_port_against_scope(&wildcard_scope, "192.168.1.1", 443, false).is_err());
    assert!(validate_host_port_against_scope(&wildcard_scope, "127.0.0.1", 443, true).is_ok());
}

/// Builds a synthetic ABI v1 `.wasm` module exporting `bf_init`, `bf_invoke`, and
/// `bf_stream_{open,outbound,inbound,close}`, and importing `host_log`, `host_now_ms`,
/// `host_sleep_ms`, `host_random_bytes`, `host_kv_{set,get,del}`.
fn build_full_hostcall_wasm() -> Vec<u8> {
    let mut wasm = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];

    // Types:
    // 0: () -> i32
    // 1: (i32) -> i32
    // 2: (i32, i32) -> ()
    // 3: (i32, i32) -> i32
    // 4: (i32, i32, i32) -> i64
    // 5: (i32) -> ()
    // 6: (i32, i32, i32) -> i32 (host_log)
    // 7: () -> i64 (host_now_ms)
    // 8: (i32, i32, i32, i32) -> i32 (host_kv_set / host_kv_get)
    let mut types = vec![9];
    types.extend_from_slice(&[0x60, 0, 1, 0x7f]);
    types.extend_from_slice(&[0x60, 1, 0x7f, 1, 0x7f]);
    types.extend_from_slice(&[0x60, 2, 0x7f, 0x7f, 0]);
    types.extend_from_slice(&[0x60, 2, 0x7f, 0x7f, 1, 0x7f]);
    types.extend_from_slice(&[0x60, 3, 0x7f, 0x7f, 0x7f, 1, 0x7e]);
    types.extend_from_slice(&[0x60, 1, 0x7f, 0]);
    types.extend_from_slice(&[0x60, 3, 0x7f, 0x7f, 0x7f, 1, 0x7f]);
    types.extend_from_slice(&[0x60, 0, 1, 0x7e]);
    types.extend_from_slice(&[0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f]);
    push_section(&mut wasm, 1, &types);

    // Imports (indices 0..=6):
    let mut imp = vec![7];
    for (name, ty) in [
        ("host_log", 6u8),
        ("host_now_ms", 7),
        ("host_sleep_ms", 1),
        ("host_random_bytes", 3),
        ("host_kv_set", 8),
        ("host_kv_get", 8),
        ("host_kv_del", 3),
    ] {
        push_name(&mut imp, "bootfi_host");
        push_name(&mut imp, name);
        imp.extend_from_slice(&[0x00, ty]);
    }
    push_section(&mut wasm, 2, &imp);

    // Functions (indices 7..=15):
    // 7: bf_abi_version (t0)
    // 8: bf_alloc (t1)
    // 9: bf_dealloc (t2)
    // 10: bf_init (t3)
    // 11: bf_invoke (t4)
    // 12: bf_stream_open (t3)
    // 13: bf_stream_outbound (t4)
    // 14: bf_stream_inbound (t4)
    // 15: bf_stream_close (t5)
    push_section(&mut wasm, 3, &[9, 0, 1, 2, 3, 4, 3, 4, 4, 5]);
    // Memory: min 2 pages, max 4 pages
    push_section(&mut wasm, 5, &[1, 0x01, 0x02, 0x04]);
    // Global 0: mutable i32 bump = 2048
    push_section(&mut wasm, 6, &[1, 0x7f, 0x01, 0x41, 0x80, 0x10, 0x0b]);

    let mut exp = vec![10];
    push_name(&mut exp, "memory");
    exp.extend_from_slice(&[0x02, 0x00]);
    for (name, idx) in [
        ("bf_abi_version", 7u8),
        ("bf_alloc", 8),
        ("bf_dealloc", 9),
        ("bf_init", 10),
        ("bf_invoke", 11),
        ("bf_stream_open", 12),
        ("bf_stream_outbound", 13),
        ("bf_stream_inbound", 14),
        ("bf_stream_close", 15),
    ] {
        push_name(&mut exp, name);
        exp.extend_from_slice(&[0x00, idx]);
    }
    push_section(&mut wasm, 7, &exp);

    // Code bodies 7..=15
    // 7: bf_abi_version -> 1
    let b_abi = vec![0x00, 0x41, 0x01, 0x0b];
    // 8: bf_alloc(len) -> bump ptr (simple wrap inside page 1 >= 2048)
    let b_alloc = vec![
        1, 1, 0x7f, 0x23, 0x00, 0x21, 0x01, 0x23, 0x00, 0x20, 0x00, 0x6a, 0x24, 0x00, 0x20, 0x01,
        0x0b,
    ];
    // 9: bf_dealloc
    let b_dealloc = vec![0x00, 0x0b];
    // 10: bf_init(ptr, len) -> calls host_log(1, ptr, len), host_now_ms(), host_sleep_ms(1),
    //     host_random_bytes(512, 8), host_kv_set(16, 2, 32, 4), host_kv_get(16, 2, 64, 8),
    //     host_kv_del(16, 2), returns 0.
    let b_init = vec![
        0x00, // host_log(1, ptr, len)
        0x41, 0x01, 0x20, 0x00, 0x20, 0x01, 0x10, 0x00, 0x1a, // host_now_ms()
        0x10, 0x01, 0x1a, // host_sleep_ms(1)
        0x41, 0x01, 0x10, 0x02, 0x1a, // host_random_bytes(512, 8)
        0x41, 0x80, 0x04, 0x41, 0x08, 0x10, 0x03, 0x1a, // host_kv_set(16, 2, 32, 4)
        0x41, 0x10, 0x41, 0x02, 0x41, 0x20, 0x41, 0x04, 0x10, 0x04, 0x1a,
        // host_kv_get(16, 2, 64, 8)
        0x41, 0x10, 0x41, 0x02, 0x41, 0x40, 0x41, 0x08, 0x10, 0x05, 0x1a,
        // host_kv_del(16, 2)
        0x41, 0x10, 0x41, 0x02, 0x10, 0x06, 0x1a, // return 0
        0x41, 0x00, 0x0b,
    ];
    // 11: bf_invoke(op, ptr, len) ->
    //     for op in {3, 4, 5} returns "{\"action\":\"pass\"}" (offset 256, len 17)
    //     otherwise returns "{}" (offset 128, len 2)
    let mut b_invoke = vec![0x00];
    b_invoke.extend_from_slice(&[
        0x20, 0x00, 0x41, 0x03, 0x46, // op == 3
        0x20, 0x00, 0x41, 0x04, 0x46, 0x72, // | op == 4
        0x20, 0x00, 0x41, 0x05, 0x46, 0x72, // | op == 5
        0x04, 0x7e, // if (result i64)
        0x41, 0x80, 0x02, 0xad, 0x42, 0x20, 0x86, 0x42, 0x11, 0x84, // (256 << 32) | 17
        0x05, // else
        0x41, 0x80, 0x01, 0xad, 0x42, 0x20, 0x86, 0x42, 0x02, 0x84, // (128 << 32) | 2
        0x0b, // end
        0x0b,
    ]);
    // 12: bf_stream_open(ptr, len) -> 1
    let b_sopen = vec![0x00, 0x41, 0x01, 0x0b];
    // 13 & 14: bf_stream_outbound/inbound(handle, ptr, len) -> echoes (ptr, len)
    let b_secho = vec![
        0x00, 0x20, 0x01, 0xad, 0x42, 0x20, 0x86, 0x20, 0x02, 0xad, 0x84, 0x0b,
    ];
    // 15: bf_stream_close(handle)
    let b_sclose = vec![0x00, 0x0b];

    let mut code = vec![9];
    for body in [
        b_abi,
        b_alloc,
        b_dealloc,
        b_init,
        b_invoke,
        b_sopen,
        b_secho.clone(),
        b_secho,
        b_sclose,
    ] {
        push_uleb(&mut code, body.len());
        code.extend_from_slice(&body);
    }
    push_section(&mut wasm, 10, &code);

    // Data section: write key "ok" at 16, value "test" at 32, "{}" at 128, "{\"action\":\"pass\"}" at 256
    let mut data = vec![4];
    data.extend_from_slice(&[0x00, 0x41, 0x10, 0x0b, 0x02, b'o', b'k']);
    data.extend_from_slice(&[0x00, 0x41, 0x20, 0x0b, 0x04, b't', b'e', b's', b't']);
    data.extend_from_slice(&[0x00, 0x41, 0x80, 0x01, 0x0b, 0x02, b'{', b'}']);
    let pass_json = br#"{"action":"pass"}"#;
    data.extend_from_slice(&[0x00, 0x41, 0x80, 0x02, 0x0b, pass_json.len() as u8]);
    data.extend_from_slice(pass_json);
    push_section(&mut wasm, 11, &data);

    wasm
}

#[test]
fn wasm_sandbox_executes_hostcalls_init_stream_and_all_json_invoke_hooks() {
    let wasm = build_full_hostcall_wasm();
    let mut manifest = sample_manifest();
    manifest.capabilities = vec![
        PluginCapability::Log,
        PluginCapability::Clock,
        PluginCapability::CryptoRandom,
        PluginCapability::KvState,
        PluginCapability::StreamTransform,
        PluginCapability::StrategyProvider,
        PluginCapability::PolicyHook,
        PluginCapability::DnsHook,
        PluginCapability::DiagnosticProbe,
        PluginCapability::AutoTuneAdvisor,
        PluginCapability::SubscriptionParser,
        PluginCapability::EventObserver,
    ];
    manifest.hooks = vec![
        PluginHookKind::StreamTransform,
        PluginHookKind::StrategyProvider,
        PluginHookKind::PolicyHook,
        PluginHookKind::DnsHook,
        PluginHookKind::DiagnosticProbe,
        PluginHookKind::AutoTuneAdvisor,
        PluginHookKind::SubscriptionParser,
        PluginHookKind::EventObserver,
    ];
    manifest.limits.fuel_per_call = 200_000;

    let bundle = match pack_unsigned_plugin_bundle(manifest, &wasm) {
        Ok(b) => b,
        Err(e) => panic!("pack failed: {e}"),
    };
    let pin = match compute_bundle_sha256_hex(&bundle) {
        Ok(h) => h,
        Err(e) => panic!("hash failed: {e}"),
    };
    let trust = PluginTrustPolicy {
        allow_unsigned_dev: true,
        trusted_signer_pubkeys_hex: Vec::new(),
        pinned_dev_sha256_hex: vec![pin],
    };
    let report = inspect_plugin_bundle(&bundle, &trust);
    assert!(report.ok, "inspect failed: {:?}", report.error);

    let verified = match verify_plugin_bundle(&bundle, &trust) {
        Ok(v) => v,
        Err(e) => panic!("verify failed: {e}"),
    };
    let compiled =
        match CompiledWasmPlugin::compile(verified, Arc::new(DefaultPluginNetBridge::default())) {
            Ok(c) => Arc::new(c),
            Err(e) => panic!("compile failed: {e}"),
        };
    let rt = WasmPluginRuntime::new(compiled);

    assert!(rt
        .init(&bootfi_plugin_api::PluginInitPayload {
            plugin_id: "org.bootfi.test.xor".to_string(),
            config_json: "{}".to_string(),
            secrets: Default::default(),
        })
        .is_ok());

    let mut st = match rt.open_stream(&bootfi_plugin_api::StreamMeta::default()) {
        Ok(s) => s,
        Err(e) => panic!("open_stream failed: {e}"),
    };
    assert_eq!(
        match st.transform_outbound(b"hello") {
            Ok(v) => v,
            Err(e) => panic!("outbound failed: {e}"),
        },
        b"hello"
    );
    assert_eq!(
        match st.transform_inbound(b"world") {
            Ok(v) => v,
            Err(e) => panic!("inbound failed: {e}"),
        },
        b"world"
    );
    st.close();

    assert!(rt
        .recommend_strategy(&bootfi_plugin_api::PluginStrategyRequest::default())
        .is_ok());
    assert!(rt
        .evaluate_policy(&bootfi_plugin_api::PluginPolicyRequest::default())
        .is_ok());
    assert!(rt
        .resolve_dns(&bootfi_plugin_api::PluginDnsResolveRequest::default())
        .is_ok());
    assert!(rt
        .filter_dns_response(&bootfi_plugin_api::PluginDnsFilterRequest::default())
        .is_ok());
    assert!(rt
        .run_diagnostic(&bootfi_plugin_api::PluginDiagRequest::default())
        .is_ok());
    assert!(rt
        .advise_autotune(&bootfi_plugin_api::PluginAutoTuneRequest::default())
        .is_ok());
    assert!(rt
        .parse_subscription(&bootfi_plugin_api::PluginSubscriptionParseRequest::default())
        .is_ok());
    rt.observe_event(&bootfi_plugin_api::PluginEventNotice::default());
}
