//! JNI boundary between Android Kotlin service (`org.bootfi.android.nativebridge.NativeEngine`)
//! and the Rust BootFI core. Every entry point is panic-shielded and multi-session safe.

use bootfi_engine::{EventSink, OwnerResolver};
use bootfi_model::{AppOwner, EngineEvent, EngineEventKind, TransportProto};
use bootfi_transport::SocketProtector;
use jni::objects::{GlobalRef, JString, JValue};
use jni::{JNIEnv, JavaVM};
use parking_lot::Mutex;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::sync::oneshot;

pub(super) fn clear_jni_exception(env: &mut JNIEnv<'_>) -> bool {
    if matches!(env.exception_check(), Ok(true)) {
        let _ = env.exception_clear();
        true
    } else {
        false
    }
}

pub(super) struct JniCallbacksBridge {
    pub(super) jvm: JavaVM,
    pub(super) callback_ref: GlobalRef,
}

impl SocketProtector for JniCallbacksBridge {
    fn protect(&self, raw_fd: i32) -> io::Result<()> {
        let mut env = self
            .jvm
            .attach_current_thread()
            .map_err(|e| io::Error::other(format!("JNI attach failed: {e}")))?;
        let res = env.call_method(
            self.callback_ref.as_obj(),
            "protectSocket",
            "(I)Z",
            &[JValue::Int(raw_fd)],
        );
        if clear_jni_exception(&mut env) {
            return Err(io::Error::other("protectSocket threw Java exception"));
        }
        let val = res.map_err(|e| io::Error::other(format!("protectSocket JNI error: {e}")))?;
        let allowed = val.z().unwrap_or(false);
        if allowed {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "VpnService.protect returned false",
            ))
        }
    }
}

impl OwnerResolver for JniCallbacksBridge {
    fn resolve_owner(&self, proto: TransportProto, src: SocketAddr, dst: SocketAddr) -> AppOwner {
        let Ok(mut env) = self.jvm.attach_current_thread() else {
            return AppOwner::Unknown;
        };
        let proto_num: i32 = match proto {
            TransportProto::Tcp => 6,
            TransportProto::Udp => 17,
        };
        let out = env.with_local_frame(16, |env| -> jni::errors::Result<AppOwner> {
            let Ok(src_ip_j) = env.new_string(src.ip().to_string()) else {
                clear_jni_exception(env);
                return Ok(AppOwner::Unknown);
            };
            let Ok(dst_ip_j) = env.new_string(dst.ip().to_string()) else {
                clear_jni_exception(env);
                return Ok(AppOwner::Unknown);
            };
            let res = env.call_method(
                self.callback_ref.as_obj(),
                "getConnectionOwnerUid",
                "(ILjava/lang/String;ILjava/lang/String;I)I",
                &[
                    JValue::Int(proto_num),
                    JValue::Object(&src_ip_j),
                    JValue::Int(i32::from(src.port())),
                    JValue::Object(&dst_ip_j),
                    JValue::Int(i32::from(dst.port())),
                ],
            );
            if clear_jni_exception(env) {
                return Ok(AppOwner::Unknown);
            }
            match res.and_then(|v| v.i()) {
                Ok(uid) if uid >= 0 => {
                    let pkg_res = env.call_method(
                        self.callback_ref.as_obj(),
                        "getPackageForUid",
                        "(I)Ljava/lang/String;",
                        &[JValue::Int(uid)],
                    );
                    let pkg = if clear_jni_exception(env) {
                        format!("uid:{uid}")
                    } else {
                        pkg_res
                            .ok()
                            .and_then(|v| v.l().ok())
                            .and_then(|obj| {
                                if obj.is_null() {
                                    None
                                } else {
                                    let jstr = JString::from(obj);
                                    let got = env.get_string(&jstr).ok().map(String::from);
                                    clear_jni_exception(env);
                                    got
                                }
                            })
                            .filter(|s| !s.is_empty())
                            .unwrap_or_else(|| format!("uid:{uid}"))
                    };
                    Ok(AppOwner::Known {
                        uid: uid as u32,
                        package_name: pkg,
                    })
                }
                _ => Ok(AppOwner::Unknown),
            }
        });
        out.unwrap_or(AppOwner::Unknown)
    }
}

impl JniCallbacksBridge {
    pub(super) fn emit_raw_event_json(&self, json: &str) {
        let Ok(mut env) = self.jvm.attach_current_thread() else {
            return;
        };
        let _ = env.with_local_frame(8, |env| -> jni::errors::Result<()> {
            if let Ok(jstr) = env.new_string(json) {
                let _ = env.call_method(
                    self.callback_ref.as_obj(),
                    "onEngineEvent",
                    "(Ljava/lang/String;)V",
                    &[JValue::Object(&jstr)],
                );
            }
            clear_jni_exception(env);
            Ok(())
        });
    }
}

impl EventSink for JniCallbacksBridge {
    fn on_event(&self, event: EngineEvent) {
        if let Ok(json) = serde_json::to_string(&event) {
            self.emit_raw_event_json(&json);
        }
    }
}

pub(super) struct ReadyForwardSink {
    pub(super) inner: Arc<dyn EventSink>,
    pub(super) ready_tx: Mutex<Option<oneshot::Sender<()>>>,
}

impl EventSink for ReadyForwardSink {
    fn on_event(&self, event: EngineEvent) {
        if matches!(event.kind, EngineEventKind::Ready) {
            if let Some(tx) = self.ready_tx.lock().take() {
                let _ = tx.send(());
            }
        }
        self.inner.on_event(event);
    }
}

pub(super) const MAX_JNI_STRING_CHARS: i32 = 8 * 1024 * 1024;
pub(super) const MAX_JNI_SHORT_STRING_CHARS: i32 = 64 * 1024;

pub(super) fn read_jstring_bounded(
    env: &mut JNIEnv<'_>,
    s: &JString<'_>,
    max_chars: i32,
) -> Result<String, String> {
    if s.is_null() {
        return Err("JNI string is null".to_string());
    }
    let len_val = env.call_method(s, "length", "()I", &[]).map_err(|e| {
        clear_jni_exception(env);
        format!("JNI string length error: {e}")
    })?;
    let char_len = len_val.i().map_err(|e| {
        clear_jni_exception(env);
        format!("JNI string length decode error: {e}")
    })?;
    if char_len < 0 || char_len > max_chars {
        return Err(format!(
            "JNI string length {char_len} exceeds limit {max_chars}"
        ));
    }
    let java_str = env.get_string(s).map_err(|e| {
        clear_jni_exception(env);
        format!("JNI string read error: {e}")
    })?;
    Ok(java_str.into())
}

pub(super) fn read_jstring(env: &mut JNIEnv<'_>, s: &JString<'_>) -> Result<String, String> {
    read_jstring_bounded(env, s, MAX_JNI_STRING_CHARS)
}

pub(super) fn read_secret_jstring(
    env: &mut JNIEnv<'_>,
    s: &JString<'_>,
) -> Result<zeroize::Zeroizing<String>, String> {
    read_jstring(env, s).map(zeroize::Zeroizing::new)
}

pub(super) fn new_jstring<'local>(env: &mut JNIEnv<'local>, text: &str) -> JString<'local> {
    clear_jni_exception(env);
    match env.new_string(text) {
        Ok(s) => s,
        Err(_) => {
            clear_jni_exception(env);
            env.new_string("{}").unwrap_or_else(|_| {
                clear_jni_exception(env);
                JString::default()
            })
        }
    }
}
