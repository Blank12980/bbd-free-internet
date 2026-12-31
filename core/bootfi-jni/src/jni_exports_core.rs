//! JNI boundary between Android Kotlin service (`org.bootfi.android.nativebridge.NativeEngine`)
//! and the Rust BootFI core. Every entry point is panic-shielded and multi-session safe.

#[cfg(not(unix))]
use bootfi_engine::create_channel_tun_pair;
use bootfi_engine::{EventSink, OwnerResolver, TunHandle};
use bootfi_model::SessionId;
use bootfi_transport::{SharedProtector, SocketProtector};
use jni::objects::{JClass, JObject, JString};
use jni::sys::{jboolean, jint, jlong, JNI_FALSE, JNI_TRUE};
use jni::JNIEnv;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use crate::callbacks::*;
use crate::diagnostics_handler::*;
use crate::http_handler::*;
use crate::runtime::*;
use crate::session_handlers::*;

#[no_mangle]
pub extern "system" fn Java_org_bootfi_android_nativebridge_NativeEngine_nativePreviewRoute<
    'local,
>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    session_id: jlong,
    request_json: JString<'local>,
) -> JString<'local> {
    let json = catch_unwind(AssertUnwindSafe(|| {
        match read_jstring(&mut env, &request_json) {
            Ok(req_str) => handle_preview_route(session_id, &req_str),
            Err(msg) => handle_preview_route(session_id, &msg),
        }
    }))
    .unwrap_or_else(|_| "{\"ok\":false,\"reason_code\":\"native_panic\"}".to_string());
    new_jstring(&mut env, &json)
}

#[no_mangle]
pub extern "system" fn Java_org_bootfi_android_nativebridge_NativeEngine_nativeValidateConfig<
    'local,
>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    config_json: JString<'local>,
    own_package: JString<'local>,
) -> JString<'local> {
    let json = catch_unwind(AssertUnwindSafe(|| {
        let cfg_str = match read_jstring(&mut env, &config_json) {
            Ok(s) => s,
            Err(msg) => return format!(
                "{{\"valid\":false,\"errors\":[{{\"path\":\"config\",\"code\":\"invalid_address\",\"message\":{}}}]}}",
                serde_json::to_string(&msg).unwrap_or_else(|_| "\"validation error\"".to_string())
            ),
        };
        let pkg_str = match read_jstring(&mut env, &own_package) {
            Ok(s) => s,
            Err(msg) => return format!(
                "{{\"valid\":false,\"errors\":[{{\"path\":\"config\",\"code\":\"invalid_address\",\"message\":{}}}]}}",
                serde_json::to_string(&msg).unwrap_or_else(|_| "\"validation error\"".to_string())
            ),
        };
        handle_validate_config(&cfg_str, &pkg_str)
    }))
    .unwrap_or_else(|_| "{\"valid\":false,\"errors\":[{\"path\":\"jni\",\"code\":\"invalid_address\",\"message\":\"native panic prevented\"}]}".to_string());
    new_jstring(&mut env, &json)
}

#[no_mangle]
pub extern "system" fn Java_org_bootfi_android_nativebridge_NativeEngine_nativeStartSession<
    'local,
>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    tun_fd: jint,
    config_json: JString<'local>,
    secrets_json: JString<'local>,
    own_package: JString<'local>,
    callbacks: JObject<'local>,
) -> JString<'local> {
    #[cfg(unix)]
    let mut guarded_fd = OwnedRawFd::new(tun_fd);

    let outcome = catch_unwind(AssertUnwindSafe(|| -> Result<SessionId, String> {
        let cfg_str = read_jstring(&mut env, &config_json)?;
        let sec_str = read_secret_jstring(&mut env, &secrets_json)?;
        let pkg_str = read_jstring(&mut env, &own_package)?;
        handle_start_session(
            StartSessionParams {
                cfg_str: &cfg_str,
                sec_str: &sec_str,
                plug_str: None,
                pkg_str: &pkg_str,
                ready_timeout: Duration::from_millis(3000),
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
pub extern "system" fn Java_org_bootfi_android_nativebridge_NativeEngine_nativeUpdatePolicy<
    'local,
>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    session_id: jlong,
    config_json: JString<'local>,
    secrets_json: JString<'local>,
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
        handle_update_policy(session_id, &cfg_str, &sec_str, &pkg_str)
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
pub extern "system" fn Java_org_bootfi_android_nativebridge_NativeEngine_nativeNotifyNetworkChange<
    'local,
>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    session_id: jlong,
    network_json: JString<'local>,
) -> jboolean {
    let res = catch_unwind(AssertUnwindSafe(|| -> bool {
        let Ok(net_str) = read_jstring(&mut env, &network_json) else {
            return false;
        };
        handle_notify_network_change(session_id, &net_str)
    }));
    if res.unwrap_or(false) {
        JNI_TRUE
    } else {
        JNI_FALSE
    }
}

#[no_mangle]
pub extern "system" fn Java_org_bootfi_android_nativebridge_NativeEngine_nativeStopSession<
    'local,
>(
    _env: JNIEnv<'local>,
    _class: JClass<'local>,
    session_id: jlong,
) -> jboolean {
    let res = catch_unwind(AssertUnwindSafe(|| handle_stop_session(session_id)));
    if res.unwrap_or(false) {
        JNI_TRUE
    } else {
        JNI_FALSE
    }
}

#[no_mangle]
pub extern "system" fn Java_org_bootfi_android_nativebridge_NativeEngine_nativeGetStatus<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    session_id: jlong,
) -> JString<'local> {
    let json = catch_unwind(AssertUnwindSafe(|| handle_get_status(session_id)))
        .unwrap_or_else(|_| "{\"active\":false}".to_string());
    new_jstring(&mut env, &json)
}

#[no_mangle]
pub extern "system" fn Java_org_bootfi_android_nativebridge_NativeEngine_nativeExportDiagnostics<
    'local,
>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    session_id: jlong,
) -> JString<'local> {
    let json = catch_unwind(AssertUnwindSafe(|| handle_export_diagnostics(session_id)))
        .unwrap_or_else(|_| "{\"active\":false,\"note\":\"no active session\"}".to_string());
    new_jstring(&mut env, &json)
}

#[no_mangle]
pub extern "system" fn Java_org_bootfi_android_nativebridge_NativeEngine_nativeExportPcap<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    session_id: jlong,
) -> jni::sys::jbyteArray {
    match catch_unwind(AssertUnwindSafe(|| handle_export_pcap(session_id))) {
        Ok(Some(bytes)) => match env.byte_array_from_slice(&bytes) {
            Ok(arr) => arr.into_raw(),
            Err(_) => std::ptr::null_mut(),
        },
        _ => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "system" fn Java_org_bootfi_android_nativebridge_NativeEngine_nativeSetSiteTrackingEnabled<
    'local,
>(
    _env: JNIEnv<'local>,
    _class: JClass<'local>,
    session_id: jlong,
    enabled: jboolean,
) -> jboolean {
    let ok = catch_unwind(AssertUnwindSafe(|| {
        handle_set_site_tracking(session_id, enabled != JNI_FALSE)
    }))
    .unwrap_or(false);
    if ok {
        JNI_TRUE
    } else {
        JNI_FALSE
    }
}

#[no_mangle]
pub extern "system" fn Java_org_bootfi_android_nativebridge_NativeEngine_nativeDrainSiteVisits<
    'local,
>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    session_id: jlong,
) -> JString<'local> {
    let json = catch_unwind(AssertUnwindSafe(|| handle_drain_site_visits(session_id)))
        .unwrap_or_else(|_| "[]".to_string());
    new_jstring(&mut env, &json)
}

#[no_mangle]
pub extern "system" fn Java_org_bootfi_android_nativebridge_NativeEngine_nativeProbeNode<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    node_json: JString<'local>,
    secrets_json: JString<'local>,
    callbacks: JObject<'local>,
) -> JString<'local> {
    let res = catch_unwind(AssertUnwindSafe(|| -> ProbeNodeResponse {
        let Ok(node_str) = read_jstring(&mut env, &node_json) else {
            return ProbeNodeResponse::err(false, None, "Invalid node JSON string");
        };
        let Ok(sec_str) = read_secret_jstring(&mut env, &secrets_json) else {
            return ProbeNodeResponse::err(false, None, "Invalid secrets JSON string");
        };
        handle_probe_node_with_plugins(&node_str, &sec_str, None, || {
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
pub extern "system" fn Java_org_bootfi_android_nativebridge_NativeEngine_nativeCancelDiagnostics<
    'local,
>(
    _env: JNIEnv<'local>,
    _class: JClass<'local>,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let slot = diag_cancel_slot().lock();
        if let Some(flag) = slot.as_ref() {
            flag.store(true, Ordering::Relaxed);
        } else {
            // Cancel arrived while JNI was still parsing request/secrets JSON before installing the flag.
            *pending_diag_cancel().lock() = Some(std::time::Instant::now());
        }
    }));
}

#[no_mangle]
pub extern "system" fn Java_org_bootfi_android_nativebridge_NativeEngine_nativeNotifyPowerState<
    'local,
>(
    _env: JNIEnv<'local>,
    _class: JClass<'local>,
    session_id: jlong,
    screen_off: jboolean,
    device_idle: jboolean,
    power_save_os: jboolean,
) -> jboolean {
    let ok = catch_unwind(AssertUnwindSafe(|| {
        handle_notify_power_state(
            session_id,
            screen_off != JNI_FALSE,
            device_idle != JNI_FALSE,
            power_save_os != JNI_FALSE,
        )
    }))
    .unwrap_or(false);
    if ok {
        JNI_TRUE
    } else {
        JNI_FALSE
    }
}

#[no_mangle]
pub extern "system" fn Java_org_bootfi_android_nativebridge_NativeEngine_nativeRunDiagnostics<
    'local,
>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    request_json: JString<'local>,
    callbacks: JObject<'local>,
) -> JString<'local> {
    execute_diagnostics_jni(env, request_json, None, callbacks)
}

#[no_mangle]
pub extern "system" fn Java_org_bootfi_android_nativebridge_NativeEngine_nativeHttpRequest<
    'local,
>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    request_json: JString<'local>,
    profile_json: JString<'local>,
    secrets_json: JString<'local>,
    callbacks: JObject<'local>,
) -> JString<'local> {
    let json = zeroize::Zeroizing::new(
        catch_unwind(AssertUnwindSafe(|| -> Result<String, String> {
            let req_str = read_secret_jstring(&mut env, &request_json)?;
            let prof_str = read_jstring(&mut env, &profile_json)?;
            let sec_str = read_secret_jstring(&mut env, &secrets_json)?;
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
            Ok(handle_native_http_request(
                &req_str, &prof_str, &sec_str, protector,
            ))
        }))
        .unwrap_or_else(|_| {
            Ok(serde_json::json!({
                "ok": false,
                "status_code": 0,
                "headers": {},
                "body_b64": "",
                "via": null,
                "error": "native panic prevented in nativeHttpRequest"
            })
            .to_string())
        })
        .unwrap_or_else(|e| {
            serde_json::json!({
                "ok": false,
                "status_code": 0,
                "headers": {},
                "body_b64": "",
                "via": null,
                "error": e
            })
            .to_string()
        }),
    );
    new_jstring(&mut env, &json)
}
