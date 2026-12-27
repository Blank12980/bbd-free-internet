//! JNI boundary between Android Kotlin service (`org.bootfi.android.nativebridge.NativeEngine`)
//! and the Rust BootFI core. Every entry point is panic-shielded and multi-session safe.

#[cfg(not(unix))]
use bootfi_engine::create_channel_tun_pair;
use bootfi_engine::{EventSink, OwnerResolver, TunHandle};
use bootfi_model::SessionId;
use bootfi_transport::{SharedProtector, SocketProtector};
use jni::objects::{JClass, JObject, JString};
use jni::sys::{jint, jlong};
use jni::JNIEnv;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;
use std::time::Duration;

use crate::callbacks::*;
use crate::diagnostics_handler::*;
use crate::plugin_handlers::*;
use crate::runtime::*;
use crate::session_handlers::*;

#[no_mangle]
pub extern "system" fn Java_org_bootfi_android_nativebridge_NativeEngine_nativeRunDiagnosticsWithSecrets<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    request_json: JString<'local>,
    secrets_json: JString<'local>,
    callbacks: JObject<'local>,
) -> JString<'local> {
    execute_diagnostics_jni(env, request_json, Some(secrets_json), callbacks)
}

#[no_mangle]
pub extern "system" fn Java_org_bootfi_android_nativebridge_NativeEngine_nativeRegisterWarpAccount<
    'local,
>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    callbacks: JObject<'local>,
) -> JString<'local> {
    let result = catch_unwind(AssertUnwindSafe(|| -> Result<String, String> {
        let jvm = env.get_java_vm().map_err(|e| {
            clear_jni_exception(&mut env);
            format!("failed to get JavaVM: {e}")
        })?;
        let callback_ref = env.new_global_ref(callbacks).map_err(|e| {
            clear_jni_exception(&mut env);
            format!("failed to pin callbacks: {e}")
        })?;
        let protector: Arc<dyn SocketProtector> =
            Arc::new(JniCallbacksBridge { jvm, callback_ref });
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("failed to create Tokio runtime: {e}"))?;
        let out = match rt.block_on(bootfi_transport::register_warp_account(
            None,
            Duration::from_secs(8),
            protector.as_ref(),
        )) {
            Ok(reg) => Ok(serde_json::json!({ "ok": true, "registration": reg }).to_string()),
            Err(e) => Ok(serde_json::json!({ "ok": false, "error": e.to_string() }).to_string()),
        };
        rt.shutdown_timeout(Duration::from_millis(250));
        out
    }));
    let json = zeroize::Zeroizing::new(match result {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => serde_json::json!({ "ok": false, "error": e }).to_string(),
        Err(_) => serde_json::json!({ "ok": false, "error": "panic in nativeRegisterWarpAccount" })
            .to_string(),
    });
    new_jstring(&mut env, &json)
}

#[no_mangle]
pub extern "system" fn Java_org_bootfi_android_nativebridge_NativeEngine_nativeValidateConfigWithTrustedPlugins<
    'local,
>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    config_json: JString<'local>,
    own_package: JString<'local>,
    trusted_plugin_ids_json: JString<'local>,
) -> JString<'local> {
    let json = catch_unwind(AssertUnwindSafe(|| {
        let cfg_str = match read_jstring(&mut env, &config_json) {
            Ok(s) => s,
            Err(msg) => return format!(
                "{{\"valid\":false,\"errors\":[{{\"path\":\"config\",\"code\":\"invalid_address\",\"message\":{}}}]}}",
                serde_json::to_string(&msg).unwrap_or_else(|_| "\"validation error\"".to_string())
            ),
        };
        let pkg_str = match read_jstring_bounded(&mut env, &own_package, MAX_JNI_SHORT_STRING_CHARS) {
            Ok(s) => s,
            Err(msg) => return format!(
                "{{\"valid\":false,\"errors\":[{{\"path\":\"config\",\"code\":\"invalid_address\",\"message\":{}}}]}}",
                serde_json::to_string(&msg).unwrap_or_else(|_| "\"validation error\"".to_string())
            ),
        };
        let trusted_str = match read_jstring_bounded(
            &mut env,
            &trusted_plugin_ids_json,
            MAX_JNI_SHORT_STRING_CHARS,
        ) {
            Ok(s) => s,
            Err(msg) => return format!(
                "{{\"valid\":false,\"errors\":[{{\"path\":\"config\",\"code\":\"invalid_address\",\"message\":{}}}]}}",
                serde_json::to_string(&msg).unwrap_or_else(|_| "\"validation error\"".to_string())
            ),
        };
        handle_validate_config_with_trusted_plugins(&cfg_str, &pkg_str, &trusted_str)
    }))
    .unwrap_or_else(|_| "{\"valid\":false,\"errors\":[{\"path\":\"jni\",\"code\":\"invalid_address\",\"message\":\"native panic prevented\"}]}".to_string());
    new_jstring(&mut env, &json)
}

#[no_mangle]
pub extern "system" fn Java_org_bootfi_android_nativebridge_NativeEngine_nativeVerifySignedBootstrap<
    'local,
>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    payload_utf8: JString<'local>,
    signature_hex: JString<'local>,
    pubkey_hex: JString<'local>,
) -> jni::sys::jboolean {
    let ok = catch_unwind(AssertUnwindSafe(|| -> bool {
        let Ok(payload_str) =
            read_jstring_bounded(&mut env, &payload_utf8, MAX_JNI_SHORT_STRING_CHARS)
        else {
            return false;
        };
        let Ok(sig_str) =
            read_jstring_bounded(&mut env, &signature_hex, MAX_JNI_SHORT_STRING_CHARS)
        else {
            return false;
        };
        let Ok(pk_str) = read_jstring_bounded(&mut env, &pubkey_hex, MAX_JNI_SHORT_STRING_CHARS)
        else {
            return false;
        };
        bootfi_transport::verify_ed25519_bootstrap(payload_str.as_bytes(), &sig_str, &pk_str)
    }))
    .unwrap_or(false);
    u8::from(ok)
}

#[no_mangle]
pub extern "system" fn Java_org_bootfi_android_nativebridge_NativeEngine_nativeVerifySignedBootstrapV2<
    'local,
>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    domain: JString<'local>,
    payload_utf8: JString<'local>,
    signature_hex: JString<'local>,
    pubkey_hex: JString<'local>,
    now_ms: jlong,
    last_seq: jlong,
) -> jlong {
    catch_unwind(AssertUnwindSafe(|| -> jlong {
        let Ok(domain_str) = read_jstring_bounded(&mut env, &domain, MAX_JNI_SHORT_STRING_CHARS)
        else {
            return -1;
        };
        let Ok(payload_str) =
            read_jstring_bounded(&mut env, &payload_utf8, MAX_JNI_SHORT_STRING_CHARS)
        else {
            return -1;
        };
        let Ok(sig_str) =
            read_jstring_bounded(&mut env, &signature_hex, MAX_JNI_SHORT_STRING_CHARS)
        else {
            return -1;
        };
        let Ok(pk_str) = read_jstring_bounded(&mut env, &pubkey_hex, MAX_JNI_SHORT_STRING_CHARS)
        else {
            return -1;
        };
        handle_verify_signed_bootstrap_v2(
            &domain_str,
            &payload_str,
            &sig_str,
            &pk_str,
            now_ms,
            last_seq,
        )
    }))
    .unwrap_or(-1)
}

#[no_mangle]
pub extern "system" fn Java_org_bootfi_android_nativebridge_NativeEngine_nativeStartSessionWithPlugins<
    'local,
>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    tun_fd: jint,
    config_json: JString<'local>,
    secrets_json: JString<'local>,
    plugins_json: JString<'local>,
    own_package: JString<'local>,
    callbacks: JObject<'local>,
) -> JString<'local> {
    #[cfg(unix)]
    let mut guarded_fd = OwnedRawFd::new(tun_fd);

    let outcome = catch_unwind(AssertUnwindSafe(|| -> Result<SessionId, String> {
        let cfg_str = read_jstring(&mut env, &config_json)?;
        let sec_str = read_secret_jstring(&mut env, &secrets_json)?;
        let plug_str = read_jstring(&mut env, &plugins_json)?;
        let pkg_str = read_jstring_bounded(&mut env, &own_package, MAX_JNI_SHORT_STRING_CHARS)?;
        handle_start_session(
            StartSessionParams {
                cfg_str: &cfg_str,
                sec_str: &sec_str,
                plug_str: Some(&plug_str),
                pkg_str: &pkg_str,
                ready_timeout: Duration::from_millis(6000),
            },
            || {
                let jvm = env.get_java_vm().map_err(|e| {
                    clear_jni_exception(&mut env);
                    format!("Failed to get JavaVM: {e}")
                })?;
                let callback_ref = env.new_global_ref(callbacks).map_err(|e| {
                    clear_jni_exception(&mut env);
                    format!("Failed to retain JNI callback ref: {e}")
                })?;
                let bridge = Arc::new(JniCallbacksBridge { jvm, callback_ref });
                Ok((
                    Arc::clone(&bridge) as Arc<dyn SocketProtector>,
                    Arc::clone(&bridge) as Arc<dyn OwnerResolver>,
                    bridge as Arc<dyn EventSink>,
                ))
            },
            || {
                #[cfg(unix)]
                {
                    let fd = guarded_fd
                        .take()
                        .ok_or_else(|| "TUN FD already consumed".to_string())?;
                    if fd < 0 {
                        return Err("Invalid negative TUN file descriptor".to_string());
                    }
                    let unix_tun = bootfi_engine::unix_tun::UnixFdTun::from_owned_fd(fd)
                        .map_err(|e| format!("Failed to attach TUN FD: {e}"))?;
                    Ok(TunHandle::UnixFd(unix_tun))
                }
                #[cfg(not(unix))]
                {
                    let _ = tun_fd;
                    let (engine_side, _unused_client) = create_channel_tun_pair(64);
                    Ok(TunHandle::Channel(engine_side))
                }
            },
        )
    }));

    let json = format_start_session_response(outcome);
    new_jstring(&mut env, &json)
}

#[no_mangle]
pub extern "system" fn Java_org_bootfi_android_nativebridge_NativeEngine_nativeUpdatePolicyWithPlugins<
    'local,
>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    session_id: jlong,
    config_json: JString<'local>,
    secrets_json: JString<'local>,
    plugins_json: JString<'local>,
    own_package: JString<'local>,
) -> JString<'local> {
    let resp = catch_unwind(AssertUnwindSafe(|| {
        let cfg_str = match read_jstring(&mut env, &config_json) {
            Ok(s) => s,
            Err(e) => {
                return UpdatePolicyResponse {
                    ok: false,
                    policy_version: None,
                    error: Some(e),
                };
            }
        };
        let sec_str = match read_secret_jstring(&mut env, &secrets_json) {
            Ok(s) => s,
            Err(e) => {
                return UpdatePolicyResponse {
                    ok: false,
                    policy_version: None,
                    error: Some(e),
                };
            }
        };
        let plug_str = match read_jstring(&mut env, &plugins_json) {
            Ok(s) => s,
            Err(e) => {
                return UpdatePolicyResponse {
                    ok: false,
                    policy_version: None,
                    error: Some(e),
                };
            }
        };
        let pkg_str = match read_jstring(&mut env, &own_package) {
            Ok(s) => s,
            Err(e) => {
                return UpdatePolicyResponse {
                    ok: false,
                    policy_version: None,
                    error: Some(e),
                };
            }
        };
        handle_update_policy_with_plugins(session_id, &cfg_str, &sec_str, &plug_str, &pkg_str)
    }))
    .unwrap_or_else(|_| UpdatePolicyResponse {
        ok: false,
        policy_version: None,
        error: Some("native panic prevented during policy update".to_string()),
    });
    let json = serde_json::to_string(&resp).unwrap_or_else(|_| "{\"ok\":false}".to_string());
    new_jstring(&mut env, &json)
}

#[no_mangle]
pub extern "system" fn Java_org_bootfi_android_nativebridge_NativeEngine_nativeProbeNodeWithPlugins<
    'local,
>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    node_json: JString<'local>,
    secrets_json: JString<'local>,
    plugins_json: JString<'local>,
    callbacks: JObject<'local>,
) -> JString<'local> {
    let res = catch_unwind(AssertUnwindSafe(|| -> ProbeNodeResponse {
        let Ok(node_str) = read_jstring(&mut env, &node_json) else {
            return ProbeNodeResponse::err(false, None, "Invalid node JSON string");
        };
        let Ok(sec_str) = read_secret_jstring(&mut env, &secrets_json) else {
            return ProbeNodeResponse::err(false, None, "Invalid secrets JSON string");
        };
        let Ok(plug_str) = read_jstring(&mut env, &plugins_json) else {
            return ProbeNodeResponse::err(false, None, "Invalid plugins JSON string");
        };
        handle_probe_node_with_plugins(&node_str, &sec_str, Some(&plug_str), || {
            let jvm = env.get_java_vm().map_err(|_| {
                clear_jni_exception(&mut env);
                "Missing JavaVM".to_string()
            })?;
            let callback_ref = env.new_global_ref(callbacks).map_err(|_| {
                clear_jni_exception(&mut env);
                "Failed to retain callback ref".to_string()
            })?;
            Ok(Arc::new(JniCallbacksBridge { jvm, callback_ref }) as SharedProtector)
        })
    }));
    let resp = res.unwrap_or_else(|_| {
        ProbeNodeResponse::err(false, None, "native panic prevented during node probe")
    });
    let json = serde_json::to_string(&resp).unwrap_or_else(|_| "{\"ok\":false}".to_string());
    new_jstring(&mut env, &json)
}

#[no_mangle]
pub extern "system" fn Java_org_bootfi_android_nativebridge_NativeEngine_nativeRunDiagnosticsWithPlugins<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    request_json: JString<'local>,
    secrets_json: JString<'local>,
    plugins_json: JString<'local>,
    callbacks: JObject<'local>,
) -> JString<'local> {
    execute_diagnostics_with_plugins_jni(
        env,
        request_json,
        Some(secrets_json),
        Some(plugins_json),
        callbacks,
    )
}

#[no_mangle]
pub extern "system" fn Java_org_bootfi_android_nativebridge_NativeEngine_nativeInspectPluginBundle<
    'local,
>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    bundle_json: JString<'local>,
    trust_policy_json: JString<'local>,
) -> JString<'local> {
    let out = catch_unwind(AssertUnwindSafe(|| -> String {
        let Ok(b_str) = read_jstring(&mut env, &bundle_json) else {
            return serde_json::json!({
                "ok": false,
                "error": "Invalid bundle JSON string",
                "trust_status": { "status": "untrusted", "reason": "invalid string" }
            })
            .to_string();
        };
        let Ok(t_str) = read_jstring(&mut env, &trust_policy_json) else {
            return serde_json::json!({
                "ok": false,
                "error": "Invalid trust policy JSON string",
                "trust_status": { "status": "untrusted", "reason": "invalid string" }
            })
            .to_string();
        };
        handle_inspect_plugin_bundle(&b_str, &t_str)
    }))
    .unwrap_or_else(|_| {
        serde_json::json!({
            "ok": false,
            "error": "native panic prevented during plugin inspection",
            "trust_status": { "status": "untrusted", "reason": "panic" }
        })
        .to_string()
    });
    new_jstring(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_org_bootfi_android_nativebridge_NativeEngine_nativeProbePlugin<
    'local,
>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    plugin_id: JString<'local>,
    config_json: JString<'local>,
    secrets_json: JString<'local>,
    plugins_json: JString<'local>,
    callbacks: JObject<'local>,
) -> JString<'local> {
    let out = catch_unwind(AssertUnwindSafe(|| -> String {
        let Ok(id_str) = read_jstring(&mut env, &plugin_id) else {
            return serde_json::json!({ "ok": false, "error": "Invalid plugin_id" }).to_string();
        };
        let Ok(cfg_str) = read_jstring(&mut env, &config_json) else {
            return serde_json::json!({ "ok": false, "error": "Invalid config_json" }).to_string();
        };
        let Ok(sec_str) = read_secret_jstring(&mut env, &secrets_json) else {
            return serde_json::json!({ "ok": false, "error": "Invalid secrets_json" }).to_string();
        };
        let Ok(plug_str) = read_jstring(&mut env, &plugins_json) else {
            return serde_json::json!({ "ok": false, "error": "Invalid plugins_json" }).to_string();
        };
        let Ok(jvm) = env.get_java_vm() else {
            clear_jni_exception(&mut env);
            return serde_json::json!({ "ok": false, "error": "Missing JavaVM" }).to_string();
        };
        let Ok(callback_ref) = env.new_global_ref(callbacks) else {
            clear_jni_exception(&mut env);
            return serde_json::json!({ "ok": false, "error": "Failed to retain callbacks" })
                .to_string();
        };
        let protector: SharedProtector = Arc::new(JniCallbacksBridge { jvm, callback_ref });
        handle_probe_plugin(&id_str, &cfg_str, &sec_str, &plug_str, protector)
    }))
    .unwrap_or_else(|_| {
        serde_json::json!({ "ok": false, "error": "native panic prevented during plugin probe" })
            .to_string()
    });
    new_jstring(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_org_bootfi_android_nativebridge_NativeEngine_nativeParseSubscriptionWithPlugins<
    'local,
>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    raw_content: JString<'local>,
    source_url: JString<'local>,
    plugins_json: JString<'local>,
) -> JString<'local> {
    let out = catch_unwind(AssertUnwindSafe(|| -> String {
        let Ok(raw_str) = read_jstring(&mut env, &raw_content) else {
            return serde_json::json!({ "uris": [], "nodes": [], "warnings": ["invalid raw_content"] })
                .to_string();
        };
        let src_str = read_jstring(&mut env, &source_url)
            .ok()
            .filter(|s| !s.trim().is_empty());
        let Ok(plug_str) = read_jstring(&mut env, &plugins_json) else {
            return serde_json::json!({ "uris": [], "nodes": [], "warnings": ["invalid plugins_json"] })
                .to_string();
        };
        handle_parse_subscription_with_plugins(&raw_str, src_str.as_deref(), &plug_str)
    }))
    .unwrap_or_else(|_| {
        "{\"uris\":[],\"nodes\":[],\"warnings\":[\"native panic prevented\"]}".to_string()
    });
    new_jstring(&mut env, &out)
}
