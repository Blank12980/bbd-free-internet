//! JNI boundary between Android Kotlin service (`org.bootfi.android.nativebridge.NativeEngine`)
//! and the Rust BootFI core. Every entry point is panic-shielded and multi-session safe.

#[cfg(not(unix))]
use bootfi_engine::create_channel_tun_pair;
use bootfi_engine::{BootfiSession, BootfiSessionConfig, EventSink, TunHandle};
use bootfi_model::{
    AvailabilityDiagMode, AvailabilityDiagRequest, LocalCompatProfile, NodeConfig, ProfileConfig,
    SessionId, TcpDesyncMode,
};
use bootfi_transport::{DiagProgressSink, SharedProtector, SocketProtector};
use parking_lot::Mutex;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

use crate::compat_probe_service::*;
use crate::diagnostics_handler::*;
use crate::plugin_handlers::*;
use crate::runtime::*;
use crate::session_handlers::*;

#[tokio::test]
async fn signed_wasm_plugin_exercises_diag_probe_sub_and_compat_fallbacks() {
    use bootfi_plugin_api::{
        PluginBundle, PluginCapability, PluginHookKind, PluginManifest, PluginNetworkScope,
        PluginResourceLimits, PluginRuntimeSpec, PluginTrustPolicy, PLUGIN_ABI_VERSION,
        PLUGIN_BUNDLE_FORMAT,
    };
    use bootfi_plugin_host::{generate_ed25519_keypair, sign_plugin_bundle};

    struct RejectProtector;
    impl SocketProtector for RejectProtector {
        fn protect(&self, _fd: i32) -> io::Result<()> {
            Err(io::Error::new(io::ErrorKind::PermissionDenied, "rejected"))
        }
    }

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
    fn push_sleb(out: &mut Vec<u8>, mut val: i64) {
        loop {
            let mut byte = (val & 0x7f) as u8;
            val >>= 7;
            let done = (val == 0 && (byte & 0x40) == 0) || (val == -1 && (byte & 0x40) != 0);
            if !done {
                byte |= 0x80;
            }
            out.push(byte);
            if done {
                break;
            }
        }
    }
    let invoke_payload = br#"{"ok":true,"tcp":true,"checks":[{"id":"self","label":"Self","ok":true}],"recommended_strategies":{"youtube":"split:2"},"reason":"ok","uris":["vless://u@1.2.3.4:443"],"nodes":[],"warnings":[]}"#;
    let mut wasm = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    let mut types = vec![4];
    types.extend_from_slice(&[0x60, 0, 1, 0x7f]);
    types.extend_from_slice(&[0x60, 1, 0x7f, 1, 0x7f]);
    types.extend_from_slice(&[0x60, 2, 0x7f, 0x7f, 0]);
    types.extend_from_slice(&[0x60, 3, 0x7f, 0x7f, 0x7f, 1, 0x7e]);
    push_section(&mut wasm, 1, &types);
    push_section(&mut wasm, 3, &[4, 0, 1, 2, 3]);
    push_section(&mut wasm, 5, &[1, 0x01, 0x02, 0x04]);
    push_section(&mut wasm, 6, &[1, 0x7f, 0x01, 0x41, 0x80, 0x08, 0x0b]);
    let mut exp = vec![5];
    push_name(&mut exp, "memory");
    exp.extend_from_slice(&[0x02, 0x00]);
    push_name(&mut exp, "bf_abi_version");
    exp.extend_from_slice(&[0x00, 0x00]);
    push_name(&mut exp, "bf_alloc");
    exp.extend_from_slice(&[0x00, 0x01]);
    push_name(&mut exp, "bf_dealloc");
    exp.extend_from_slice(&[0x00, 0x02]);
    push_name(&mut exp, "bf_invoke");
    exp.extend_from_slice(&[0x00, 0x03]);
    push_section(&mut wasm, 7, &exp);
    let b0 = vec![0x00, 0x41, 0x01, 0x0b];
    let b1 = vec![
        1, 1, 0x7f, 0x23, 0x00, 0x21, 0x01, 0x23, 0x00, 0x20, 0x00, 0x6a, 0x24, 0x00, 0x20, 0x01,
        0x0b,
    ];
    let b2 = vec![0x00, 0x0b];
    let mut b3 = vec![0x00, 0x41, 0x80, 0x10, 0xad, 0x42, 0x20, 0x86, 0x41];
    push_sleb(&mut b3, invoke_payload.len() as i64);
    b3.extend_from_slice(&[0xad, 0x84, 0x0b]);
    let mut code = vec![4];
    for b in [b0, b1, b2, b3] {
        push_uleb(&mut code, b.len());
        code.extend_from_slice(&b);
    }
    push_section(&mut wasm, 10, &code);
    let mut data = vec![1, 0x00, 0x41, 0x80, 0x10, 0x0b];
    push_uleb(&mut data, invoke_payload.len());
    data.extend_from_slice(invoke_payload);
    push_section(&mut wasm, 11, &data);

    let Ok((pkcs8, pub_hex)) = generate_ed25519_keypair() else {
        panic!("keygen");
    };
    let manifest = PluginManifest {
        format: PLUGIN_BUNDLE_FORMAT.to_string(),
        abi_version: PLUGIN_ABI_VERSION,
        id: "org.bootfi.test.jni".to_string(),
        name: "JNI Test Plugin".to_string(),
        version: "1.0.0".to_string(),
        author: "BootFI".to_string(),
        description: "Signed test plugin".to_string(),
        license: "Apache-2.0".to_string(),
        homepage: None,
        capabilities: vec![
            PluginCapability::DiagnosticProbe,
            PluginCapability::AutoTuneAdvisor,
            PluginCapability::SubscriptionParser,
        ],
        hooks: vec![
            PluginHookKind::DiagnosticProbe,
            PluginHookKind::AutoTuneAdvisor,
            PluginHookKind::SubscriptionParser,
        ],
        config_schema: Vec::new(),
        network_scope: PluginNetworkScope::default(),
        limits: PluginResourceLimits::default(),
        min_core_version: None,
        wasm_sha256_hex: String::new(),
    };
    let Ok(signed_bundle) = sign_plugin_bundle(manifest.clone(), &wasm, &pkcs8) else {
        panic!("sign bundle");
    };
    let bad_bundle = PluginBundle {
        format: PLUGIN_BUNDLE_FORMAT.to_string(),
        manifest: PluginManifest {
            id: "org.bootfi.test.bad".to_string(),
            ..manifest
        },
        wasm_base64: "AGFzbQEAAAA=".to_string(),
        signature_hex: None,
        signer_pubkey_hex: None,
    };
    let trust = PluginTrustPolicy {
        allow_unsigned_dev: false,
        trusted_signer_pubkeys_hex: vec![pub_hex],
        pinned_dev_sha256_hex: Vec::new(),
    };
    let trust_json = serde_json::to_string(&trust).unwrap_or_default();
    let bundle_json = serde_json::to_string(&signed_bundle).unwrap_or_default();
    assert!(handle_inspect_plugin_bundle(&bundle_json, &trust_json).contains("verified_signed"));

    let spec = PluginRuntimeSpec {
        enabled: true,
        trust,
        bundles: vec![signed_bundle, bad_bundle],
    };
    let spec_json = serde_json::to_string(&spec).unwrap_or_default();
    let reject: SharedProtector = Arc::new(RejectProtector);

    // handle_probe_plugin exercises init + probe_transport -> Unsupported -> run_diagnostic
    let probe_out = handle_probe_plugin(
        "org.bootfi.test.jni",
        "{}",
        r#"{"secrets":{}}"#,
        &spec_json,
        Arc::clone(&reject),
    );
    assert!(probe_out.contains("\"ok\":true"), "probe_out={probe_out}");
    assert!(probe_out.contains("\"tcp\":true"), "probe_out={probe_out}");

    // handle_parse_subscription_with_plugins exercises rejected + SubscriptionParser hook
    let sub_out = handle_parse_subscription_with_plugins(
        "vless://example",
        Some("https://example.invalid/sub"),
        &spec_json,
    );
    assert!(sub_out.contains("rejected plugin org.bootfi.test.bad"));
    assert!(
        sub_out.contains("vless://u@1.2.3.4:443"),
        "sub_out={sub_out}"
    );

    // handle_validate_config_with_trusted_plugins with valid trusted list
    let def_cfg = serde_json::to_string(&ProfileConfig::default()).unwrap_or_default();
    assert!(handle_validate_config_with_trusted_plugins(
        &def_cfg,
        "org.bootfi.android",
        r#"["org.bootfi.test.jni"]"#,
    )
    .contains("valid"));

    // handle_run_diagnostics_with_plugins with cancel=false (empty secrets + non-empty secrets)
    let req_json = serde_json::to_string(&AvailabilityDiagRequest {
        focused: true,
        mode: AvailabilityDiagMode::Quick,
        ..AvailabilityDiagRequest::default()
    })
    .unwrap_or_default();
    let spec_json_c = spec_json.clone();
    let req_json_c = req_json.clone();
    let reject_c = Arc::clone(&reject);
    let j1 = std::thread::spawn(move || {
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hits_c = Arc::clone(&hits);
        let sink: DiagProgressSink = Arc::new(move |_ev| {
            hits_c.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        });
        handle_run_diagnostics_with_plugins(
            &req_json_c,
            None,
            Some(&spec_json_c),
            reject_c,
            Some(sink),
            Arc::new(AtomicBool::new(false)),
        )
    });
    let _ = j1.join();

    let spec_json_c2 = spec_json.clone();
    let reject_c2 = Arc::clone(&reject);
    let j2 = std::thread::spawn(move || {
        handle_run_diagnostics_with_plugins(
            &req_json,
            Some(r#"{"secrets":{"k":"v"}}"#),
            Some(&spec_json_c2),
            reject_c2,
            None,
            Arc::new(AtomicBool::new(false)),
        )
    });
    let _ = j2.join();

    // probe_compat_service on literal public IP with RejectProtector (no DNS wait, hits alt_ips fallback)
    let compat_auto = LocalCompatProfile::default();
    let r_auto = probe_compat_service(
        "IP",
        "1.1.1.1",
        false,
        false,
        &compat_auto,
        Arc::clone(&reject),
    )
    .await;
    assert!(!r_auto.ok);

    let mut compat_split = compat_auto;
    compat_split.desync_mode = TcpDesyncMode::RawSplit;
    let r_split = probe_compat_service(
        "IP",
        "1.1.1.1",
        true,
        false,
        &compat_split,
        Arc::clone(&reject),
    )
    .await;
    assert!(!r_split.ok);

    // handle_update_policy_with_plugins on an active session with signed plugin spec
    let def_cfg_c = def_cfg.clone();
    let spec_json_c3 = spec_json.clone();
    let reject_c3 = Arc::clone(&reject);
    let upd_ok = std::thread::spawn(move || {
        struct DummyOwner;
        impl bootfi_engine::OwnerResolver for DummyOwner {
            fn resolve_owner(
                &self,
                _: bootfi_model::TransportProto,
                _: SocketAddr,
                _: SocketAddr,
            ) -> bootfi_model::AppOwner {
                bootfi_model::AppOwner::Unknown
            }
        }
        let Ok(rt) = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
        else {
            panic!("rt");
        };
        let sid = 777_777_778u64;
        let (eng_tun, _cli_tun) = create_channel_tun_pair(16);
        let handle = rt.block_on(async {
            BootfiSession::start_with_system_clock(
                BootfiSessionConfig {
                    session_id: sid,
                    ..BootfiSessionConfig::default()
                },
                TunHandle::Channel(eng_tun),
                reject_c3,
                Arc::new(DummyOwner),
                Arc::new(bootfi_engine::NoopEventSink),
            )
        });
        registry().lock().insert(
            sid,
            Arc::new(RunningSession {
                runtime: BoundedRuntime::new(rt),
                handle,
                last_snapshot: Mutex::new(None),
            }),
        );
        let upd = handle_update_policy_with_plugins(
            sid as i64,
            &def_cfg_c,
            r#"{"secrets":{}}"#,
            &spec_json_c3,
            "org.bootfi.android",
        );
        let stopped = handle_stop_session(sid as i64);

        // format_start_session_response + handle_start_session branches
        assert!(format_start_session_response(Ok(Ok(1))).contains("\"session_id\":1"));
        assert!(format_start_session_response(Ok(Err("bad".into()))).contains("\"bad\""));
        let panic_res: std::thread::Result<Result<SessionId, String>> =
            std::panic::catch_unwind(|| panic!("boom"));
        assert!(format_start_session_response(panic_res).contains("native panic"));

        let mk_bridge = || {
            Ok((
                Arc::new(RejectProtector) as SharedProtector,
                Arc::new(DummyOwner) as Arc<dyn bootfi_engine::OwnerResolver>,
                Arc::new(bootfi_engine::NoopEventSink) as Arc<dyn EventSink>,
            ))
        };
        let mk_tun = || {
            let (e, _c) = create_channel_tun_pair(16);
            Ok(TunHandle::Channel(e))
        };
        assert!(handle_start_session(
            StartSessionParams {
                cfg_str: "{bad",
                sec_str: r#"{"secrets":{}}"#,
                plug_str: None,
                pkg_str: "org.bootfi.android",
                ready_timeout: Duration::from_millis(1000),
            },
            mk_bridge,
            mk_tun,
        )
        .is_err());
        assert!(handle_start_session(
            StartSessionParams {
                cfg_str: &def_cfg_c,
                sec_str: "{bad",
                plug_str: None,
                pkg_str: "org.bootfi.android",
                ready_timeout: Duration::from_millis(1000),
            },
            mk_bridge,
            mk_tun,
        )
        .is_err());
        assert!(handle_start_session(
            StartSessionParams {
                cfg_str: &def_cfg_c,
                sec_str: r#"{"secrets":{}}"#,
                plug_str: Some("{bad"),
                pkg_str: "org.bootfi.android",
                ready_timeout: Duration::from_millis(1000),
            },
            mk_bridge,
            mk_tun,
        )
        .is_err());
        let invalid_prof = ProfileConfig {
            schema_version: 0,
            ..ProfileConfig::default()
        };
        let invalid_cfg = serde_json::to_string(&invalid_prof).unwrap_or_default();
        assert!(handle_start_session(
            StartSessionParams {
                cfg_str: &invalid_cfg,
                sec_str: r#"{"secrets":{}}"#,
                plug_str: None,
                pkg_str: "org.bootfi.android",
                ready_timeout: Duration::from_millis(1000),
            },
            mk_bridge,
            mk_tun,
        )
        .is_err());
        assert!(handle_start_session(
            StartSessionParams {
                cfg_str: &invalid_cfg,
                sec_str: r#"{"secrets":{}}"#,
                plug_str: Some(""),
                pkg_str: "org.bootfi.android",
                ready_timeout: Duration::from_millis(1000),
            },
            mk_bridge,
            mk_tun,
        )
        .is_err());
        let started_no_plug = handle_start_session(
            StartSessionParams {
                cfg_str: &def_cfg_c,
                sec_str: r#"{"secrets":{}}"#,
                plug_str: None,
                pkg_str: "org.bootfi.android",
                ready_timeout: Duration::from_millis(2000),
            },
            mk_bridge,
            mk_tun,
        );
        let no_plug_ok = match started_no_plug {
            Ok(id) => handle_stop_session(id as i64),
            Err(_) => false,
        };
        let started_with_plug = handle_start_session(
            StartSessionParams {
                cfg_str: &def_cfg_c,
                sec_str: r#"{"secrets":{}}"#,
                plug_str: Some(&spec_json_c3),
                pkg_str: "org.bootfi.android",
                ready_timeout: Duration::from_millis(3000),
            },
            mk_bridge,
            mk_tun,
        );
        let with_plug_ok = match started_with_plug {
            Ok(id) => handle_stop_session(id as i64),
            Err(_) => false,
        };

        // handle_probe_node_with_plugins branches
        let rej_prot = || Ok(Arc::new(RejectProtector) as SharedProtector);
        assert!(!handle_probe_node_with_plugins("{bad", r#"{"secrets":{}}"#, None, rej_prot).ok);
        let direct_json = serde_json::to_string(&NodeConfig::direct_default()).unwrap_or_default();
        assert!(!handle_probe_node_with_plugins(&direct_json, "{bad", None, rej_prot).ok);
        assert!(
            !handle_probe_node_with_plugins(
                &direct_json,
                r#"{"secrets":{}}"#,
                Some("{bad"),
                rej_prot
            )
            .ok
        );
        assert!(
            !handle_probe_node_with_plugins(
                &direct_json,
                r#"{"secrets":{}}"#,
                Some(&spec_json_c3),
                rej_prot
            )
            .ok
        );

        upd.ok && stopped && no_plug_ok && with_plug_ok
    })
    .join()
    .unwrap_or(false);
    assert!(upd_ok);
}
