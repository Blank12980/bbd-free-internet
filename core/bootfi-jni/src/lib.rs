//! JNI boundary between Android Kotlin service (`org.bootfi.android.nativebridge.NativeEngine`)
//! and the Rust BootFI core. Every entry point is panic-shielded and multi-session safe.

#[cfg(not(unix))]
use bootfi_engine::create_channel_tun_pair;
use bootfi_engine::{
    BootfiSession, BootfiSessionConfig, BootfiSessionHandle, EventSink, OwnerResolver, TunHandle,
};
use bootfi_model::{
    strip_own_package_from_allow_list, validate_profile, AppOwner, DiagnosticSnapshot, EngineEvent,
    EngineEventKind, FailureClass, NetworkState, NodeConfig, NodeKind, ProfileConfig, SecretBundle,
    SessionId, TransportProto,
};
use bootfi_transport::{
    connect_tcp_protected, http_connect, https_connect, socks5_connect, socks5_udp_associate,
    ProxyAuth, ProxyTarget, SocketProtector, TlsClientProfile, TransportError, WireGuardTunnel,
};
use jni::objects::{GlobalRef, JClass, JObject, JString, JValue};
use jni::sys::{jboolean, jint, jlong, JNI_FALSE, JNI_TRUE};
use jni::{JNIEnv, JavaVM};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::runtime::Runtime;
use tokio::sync::oneshot;

static NEXT_SESSION_ID: AtomicU64 = AtomicU64::new(1);
static REGISTRY: OnceLock<Mutex<HashMap<SessionId, Arc<RunningSession>>>> = OnceLock::new();

fn registry() -> &'static Mutex<HashMap<SessionId, Arc<RunningSession>>> {
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

struct RunningSession {
    runtime: Runtime,
    handle: BootfiSessionHandle,
    last_snapshot: Mutex<Option<DiagnosticSnapshot>>,
}

#[cfg(unix)]
struct OwnedRawFd(Option<i32>);

#[cfg(unix)]
impl OwnedRawFd {
    fn new(fd: i32) -> Self {
        Self(Some(fd))
    }

    fn take(&mut self) -> Option<i32> {
        self.0.take()
    }
}

#[cfg(unix)]
impl Drop for OwnedRawFd {
    fn drop(&mut self) {
        if let Some(fd) = self.0.take() {
            if fd >= 0 {
                // SAFETY: closes a dup'd TUN FD if startup failed before UnixFdTun took ownership.
                unsafe {
                    libc::close(fd);
                }
            }
        }
    }
}

#[derive(Serialize, Deserialize)]
struct StartSessionResponse {
    ok: bool,
    session_id: Option<SessionId>,
    error: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct UpdatePolicyResponse {
    ok: bool,
    policy_version: Option<u64>,
    error: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct ProbeNodeResponse {
    ok: bool,
    rtt_ms: Option<u32>,
    tcp: bool,
    udp: bool,
    ipv4: bool,
    ipv6: bool,
    encrypted: bool,
    remote_dns: bool,
    failure_class: Option<FailureClass>,
    error: Option<String>,
}

impl ProbeNodeResponse {
    fn err(encrypted: bool, failure_class: Option<FailureClass>, msg: impl Into<String>) -> Self {
        Self {
            ok: false,
            rtt_ms: None,
            tcp: false,
            udp: false,
            ipv4: false,
            ipv6: false,
            encrypted,
            remote_dns: false,
            failure_class,
            error: Some(msg.into()),
        }
    }
}

fn clear_jni_exception(env: &mut JNIEnv<'_>) -> bool {
    if matches!(env.exception_check(), Ok(true)) {
        let _ = env.exception_clear();
        true
    } else {
        false
    }
}

struct JniCallbacksBridge {
    jvm: JavaVM,
    callback_ref: GlobalRef,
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
        let Ok(src_ip_j) = env.new_string(src.ip().to_string()) else {
            clear_jni_exception(&mut env);
            return AppOwner::Unknown;
        };
        let Ok(dst_ip_j) = env.new_string(dst.ip().to_string()) else {
            clear_jni_exception(&mut env);
            return AppOwner::Unknown;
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
        if clear_jni_exception(&mut env) {
            return AppOwner::Unknown;
        }
        match res.and_then(|v| v.i()) {
            Ok(uid) if uid >= 0 => {
                let pkg_res = env.call_method(
                    self.callback_ref.as_obj(),
                    "getPackageForUid",
                    "(I)Ljava/lang/String;",
                    &[JValue::Int(uid)],
                );
                let pkg = if clear_jni_exception(&mut env) {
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
                                env.get_string(&jstr).ok().map(String::from)
                            }
                        })
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| format!("uid:{uid}"))
                };
                AppOwner::Known {
                    uid: uid as u32,
                    package_name: pkg,
                }
            }
            _ => AppOwner::Unknown,
        }
    }
}

impl EventSink for JniCallbacksBridge {
    fn on_event(&self, event: EngineEvent) {
        let Ok(mut env) = self.jvm.attach_current_thread() else {
            return;
        };
        let Ok(json) = serde_json::to_string(&event) else {
            return;
        };
        if let Ok(jstr) = env.new_string(json) {
            let _ = env.call_method(
                self.callback_ref.as_obj(),
                "onEngineEvent",
                "(Ljava/lang/String;)V",
                &[JValue::Object(&jstr)],
            );
            clear_jni_exception(&mut env);
        } else {
            clear_jni_exception(&mut env);
        }
    }
}

struct ReadyForwardSink {
    inner: Arc<dyn EventSink>,
    ready_tx: Mutex<Option<oneshot::Sender<()>>>,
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

fn read_jstring(env: &mut JNIEnv<'_>, s: &JString<'_>) -> Result<String, String> {
    let java_str = env
        .get_string(s)
        .map_err(|e| format!("JNI string read error: {e}"))?;
    Ok(java_str.into())
}

fn new_jstring<'local>(env: &mut JNIEnv<'local>, text: &str) -> JString<'local> {
    env.new_string(text).unwrap_or_default()
}

fn lookup_session(sid: SessionId) -> Result<Arc<RunningSession>, String> {
    registry()
        .lock()
        .get(&sid)
        .cloned()
        .ok_or_else(|| format!("Session {sid} not active"))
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
    let result = catch_unwind(AssertUnwindSafe(|| {
        let cfg_str = read_jstring(&mut env, &config_json)?;
        let pkg_str = read_jstring(&mut env, &own_package)?;
        let profile: ProfileConfig =
            serde_json::from_str(&cfg_str).map_err(|e| format!("Invalid profile JSON: {e}"))?;
        let report = validate_profile(&profile, &pkg_str);
        serde_json::to_string(&report).map_err(|e| format!("Serialization error: {e}"))
    }));

    let json = match result {
        Ok(Ok(s)) => s,
        Ok(Err(msg)) => format!(
            "{{\"valid\":false,\"errors\":[{{\"path\":\"config\",\"code\":\"invalid_address\",\"message\":{}}}]}}",
            serde_json::to_string(&msg).unwrap_or_else(|_| "\"validation error\"".to_string())
        ),
        Err(_) => "{\"valid\":false,\"errors\":[{\"path\":\"jni\",\"code\":\"invalid_address\",\"message\":\"native panic prevented\"}]}".to_string(),
    };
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
        let sec_str = read_jstring(&mut env, &secrets_json)?;
        let pkg_str = read_jstring(&mut env, &own_package)?;

        let raw_profile: ProfileConfig =
            serde_json::from_str(&cfg_str).map_err(|e| format!("Invalid profile JSON: {e}"))?;
        let profile = strip_own_package_from_allow_list(&raw_profile, &pkg_str);
        let report = validate_profile(&profile, &pkg_str);
        if !report.valid {
            let msg = report
                .errors
                .first()
                .map(|e| e.message.clone())
                .unwrap_or_else(|| "Profile validation failed".to_string());
            return Err(msg);
        }
        let secrets: SecretBundle =
            serde_json::from_str(&sec_str).map_err(|e| format!("Invalid secrets JSON: {e}"))?;

        let jvm = env
            .get_java_vm()
            .map_err(|e| format!("Failed to get JavaVM: {e}"))?;
        let callback_ref = env
            .new_global_ref(callbacks)
            .map_err(|e| format!("Failed to retain JNI callback ref: {e}"))?;
        let bridge = Arc::new(JniCallbacksBridge { jvm, callback_ref });

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|e| format!("Tokio runtime error: {e}"))?;

        #[cfg(unix)]
        let tun = {
            let fd = guarded_fd
                .take()
                .ok_or_else(|| "TUN FD already consumed".to_string())?;
            if fd < 0 {
                return Err("Invalid negative TUN file descriptor".to_string());
            }
            let unix_tun = bootfi_engine::unix_tun::UnixFdTun::from_owned_fd(fd)
                .map_err(|e| format!("Failed to attach TUN FD: {e}"))?;
            TunHandle::UnixFd(unix_tun)
        };
        #[cfg(not(unix))]
        let tun = {
            let _ = tun_fd;
            let (engine_side, _unused_client) = create_channel_tun_pair(64);
            TunHandle::Channel(engine_side)
        };

        let session_id = NEXT_SESSION_ID.fetch_add(1, Ordering::SeqCst);
        let session_cfg = BootfiSessionConfig {
            session_id,
            own_package_name: pkg_str,
            profile,
            secrets,
            network: NetworkState::default(),
            tun_dns_ip: IpAddr::V4(Ipv4Addr::new(10, 88, 0, 2)),
            tun_dns_ipv6: Some(IpAddr::V6(std::net::Ipv6Addr::new(
                0xfd00, 0xb007, 0, 0, 0, 0, 0, 2,
            ))),
            direct_dns_server: None,
            wg_dns_server: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53)),
            max_flows: 256,
            max_total_queue_bytes: 16 * 1024 * 1024,
            connect_timeout: Duration::from_secs(6),
            tls_extra_roots_pem: Vec::new(),
            connect_addr_map: HashMap::new(),
        };

        let (ready_tx, ready_rx) = oneshot::channel();
        let ready_sink: Arc<dyn EventSink> = Arc::new(ReadyForwardSink {
            inner: Arc::clone(&bridge) as Arc<dyn EventSink>,
            ready_tx: Mutex::new(Some(ready_tx)),
        });

        let handle = runtime.block_on(async {
            let h = BootfiSession::start_with_system_clock(
                session_cfg,
                tun,
                Arc::clone(&bridge) as Arc<dyn SocketProtector>,
                Arc::clone(&bridge) as Arc<dyn OwnerResolver>,
                ready_sink,
            );
            let _ = tokio::time::timeout(Duration::from_millis(1500), ready_rx).await;
            h
        });

        registry().lock().insert(
            session_id,
            Arc::new(RunningSession {
                runtime,
                handle,
                last_snapshot: Mutex::new(None),
            }),
        );
        Ok(session_id)
    }));

    let resp = match outcome {
        Ok(Ok(id)) => StartSessionResponse {
            ok: true,
            session_id: Some(id),
            error: None,
        },
        Ok(Err(err)) => StartSessionResponse {
            ok: false,
            session_id: None,
            error: Some(err),
        },
        Err(_) => StartSessionResponse {
            ok: false,
            session_id: None,
            error: Some("native panic prevented during startup".to_string()),
        },
    };
    let json = serde_json::to_string(&resp).unwrap_or_else(|_| "{\"ok\":false}".to_string());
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
    let outcome = catch_unwind(AssertUnwindSafe(|| -> Result<u64, String> {
        let cfg_str = read_jstring(&mut env, &config_json)?;
        let sec_str = read_jstring(&mut env, &secrets_json)?;
        let pkg_str = read_jstring(&mut env, &own_package)?;

        let raw_profile: ProfileConfig =
            serde_json::from_str(&cfg_str).map_err(|e| format!("Invalid profile JSON: {e}"))?;
        let profile = strip_own_package_from_allow_list(&raw_profile, &pkg_str);
        let secrets: SecretBundle =
            serde_json::from_str(&sec_str).map_err(|e| format!("Invalid secrets JSON: {e}"))?;

        let sess = lookup_session(session_id as u64)?;
        sess.runtime
            .block_on(sess.handle.update_policy(profile, secrets))
    }));

    let resp = match outcome {
        Ok(Ok(ver)) => UpdatePolicyResponse {
            ok: true,
            policy_version: Some(ver),
            error: None,
        },
        Ok(Err(err)) => UpdatePolicyResponse {
            ok: false,
            policy_version: None,
            error: Some(err),
        },
        Err(_) => UpdatePolicyResponse {
            ok: false,
            policy_version: None,
            error: Some("native panic prevented during policy update".to_string()),
        },
    };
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
        let Ok(net_state) = serde_json::from_str::<NetworkState>(&net_str) else {
            return false;
        };
        let Ok(sess) = lookup_session(session_id as u64) else {
            return false;
        };
        sess.runtime
            .block_on(sess.handle.notify_network_change(net_state))
            .is_ok()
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
    let res = catch_unwind(AssertUnwindSafe(|| -> bool {
        let sid = session_id as u64;
        let sess_arc = registry().lock().remove(&sid);
        let Some(sess_arc) = sess_arc else {
            return true;
        };
        sess_arc
            .runtime
            .block_on(sess_arc.handle.stop(Duration::from_secs(2)));
        if let Ok(sess) = Arc::try_unwrap(sess_arc) {
            sess.runtime.shutdown_timeout(Duration::from_secs(1));
        }
        true
    }));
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
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<String, String> {
        let sess = lookup_session(session_id as u64)?;
        let snap = sess.runtime.block_on(sess.handle.status())?;
        *sess.last_snapshot.lock() = Some(snap.clone());
        serde_json::to_string(&snap).map_err(|e| e.to_string())
    }));

    let json = match res {
        Ok(Ok(s)) => s,
        _ => "{\"active\":false}".to_string(),
    };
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
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<String, String> {
        let sess = lookup_session(session_id as u64)?;
        let snap = sess.runtime.block_on(sess.handle.status())?;
        serde_json::to_string_pretty(&snap).map_err(|e| e.to_string())
    }));

    let json = match res {
        Ok(Ok(s)) => s,
        _ => "{\"active\":false,\"note\":\"no active session\"}".to_string(),
    };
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
        let Ok(sec_str) = read_jstring(&mut env, &secrets_json) else {
            return ProbeNodeResponse::err(false, None, "Invalid secrets JSON string");
        };
        let Ok(node) = serde_json::from_str::<NodeConfig>(&node_str) else {
            return ProbeNodeResponse::err(false, None, "Malformed node configuration");
        };
        let Ok(secrets) = serde_json::from_str::<SecretBundle>(&sec_str) else {
            return ProbeNodeResponse::err(false, None, "Malformed secrets bundle");
        };
        let Ok(jvm) = env.get_java_vm() else {
            return ProbeNodeResponse::err(false, None, "Missing JavaVM");
        };
        let Ok(callback_ref) = env.new_global_ref(callbacks) else {
            return ProbeNodeResponse::err(false, None, "Failed to retain callback ref");
        };
        let bridge = JniCallbacksBridge { jvm, callback_ref };
        let Ok(rt) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            return ProbeNodeResponse::err(false, None, "Probe runtime init failed");
        };

        rt.block_on(async move { probe_node_async(&node, &secrets, &bridge).await })
    }));

    let resp = res.unwrap_or_else(|_| {
        ProbeNodeResponse::err(false, None, "native panic prevented during node probe")
    });
    let json = serde_json::to_string(&resp).unwrap_or_else(|_| "{\"ok\":false}".to_string());
    new_jstring(&mut env, &json)
}

async fn resolve_probe_addr(host: &str, port: u16, allow_ipv6: bool) -> Result<SocketAddr, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    let addrs = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::lookup_host((host, port)),
    )
    .await
    .map_err(|_| format!("DNS lookup timed out for {host}"))?
    .map_err(|_| format!("Cannot resolve {host}"))?;

    let mut v4 = None;
    let mut v6 = None;
    for sa in addrs {
        if sa.is_ipv4() && v4.is_none() {
            v4 = Some(sa);
        } else if sa.is_ipv6() && allow_ipv6 && v6.is_none() {
            v6 = Some(sa);
        }
    }
    v4.or(v6)
        .ok_or_else(|| format!("No IP resolved for {host}"))
}

async fn probe_node_async(
    node: &NodeConfig,
    secrets: &SecretBundle,
    protector: &dyn SocketProtector,
) -> ProbeNodeResponse {
    let timeout = Duration::from_secs(4);
    let started = Instant::now();
    let probe_target_v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443);

    match &node.kind {
        NodeKind::Direct | NodeKind::LocalCompat(_) => {
            match connect_tcp_protected(probe_target_v4, timeout, protector, true).await {
                Ok(_) => ProbeNodeResponse {
                    ok: true,
                    rtt_ms: Some(started.elapsed().as_millis() as u32),
                    tcp: true,
                    udp: true,
                    ipv4: true,
                    ipv6: false,
                    encrypted: false,
                    remote_dns: false,
                    failure_class: None,
                    error: None,
                },
                Err(e) => ProbeNodeResponse::err(false, Some(e.failure_class()), e.to_string()),
            }
        }
        NodeKind::WireGuard(wg) => {
            let peer_sa = match resolve_probe_addr(
                &wg.endpoint_host,
                wg.endpoint_port,
                wg.local_ipv6.is_some(),
            )
            .await
            {
                Ok(sa) => sa,
                Err(msg) => {
                    return ProbeNodeResponse::err(true, Some(FailureClass::NodeUnavailable), msg)
                }
            };
            let tun = match WireGuardTunnel::new(wg, secrets, peer_sa, protector) {
                Ok(t) => t,
                Err(e) => {
                    return ProbeNodeResponse::err(true, Some(e.failure_class()), e.to_string())
                }
            };
            if let Err(e) = tun.send_handshake_initiation().await {
                return ProbeNodeResponse::err(true, Some(e.failure_class()), e.to_string());
            }
            let deadline = Instant::now() + timeout;
            loop {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return ProbeNodeResponse::err(
                        true,
                        Some(FailureClass::Network),
                        "WireGuard handshake timed out",
                    );
                }
                match tun.recv_and_decapsulate(remaining).await {
                    Ok(_) if tun.is_handshake_established() => {
                        return ProbeNodeResponse {
                            ok: true,
                            rtt_ms: Some(started.elapsed().as_millis() as u32),
                            tcp: true,
                            udp: true,
                            ipv4: wg.local_ipv4.is_some(),
                            ipv6: wg.local_ipv6.is_some(),
                            encrypted: true,
                            remote_dns: true,
                            failure_class: None,
                            error: None,
                        };
                    }
                    Ok(_) => continue,
                    Err(e) => {
                        return ProbeNodeResponse::err(true, Some(e.failure_class()), e.to_string())
                    }
                }
            }
        }
        NodeKind::Socks5(s5) => {
            let sa = match resolve_probe_addr(&s5.host, s5.port, s5.allow_ipv6).await {
                Ok(sa) => sa,
                Err(msg) => {
                    return ProbeNodeResponse::err(false, Some(FailureClass::NodeUnavailable), msg)
                }
            };
            let auth = s5.username.as_deref().map(|u| ProxyAuth {
                username: u,
                password: s5
                    .password_ref
                    .as_deref()
                    .and_then(|r| secrets.get(r))
                    .map(|v| v.expose())
                    .unwrap_or(""),
                allow_plaintext_auth: s5.allow_insecure_plaintext_auth,
            });
            let target = if s5.remote_dns {
                ProxyTarget::Domain {
                    host: "example.com".to_string(),
                    port: 443,
                }
            } else {
                ProxyTarget::SocketAddr(probe_target_v4)
            };
            match socks5_connect(sa, &target, auth.clone(), timeout, protector).await {
                Ok(_) => {
                    let udp_ok = if s5.udp_associate {
                        match socks5_udp_associate(sa, auth, timeout, protector).await {
                            Ok(_) => true,
                            Err(TransportError::Auth(msg)) => {
                                return ProbeNodeResponse::err(
                                    false,
                                    Some(FailureClass::Auth),
                                    msg,
                                );
                            }
                            Err(_) => false,
                        }
                    } else {
                        false
                    };
                    ProbeNodeResponse {
                        ok: true,
                        rtt_ms: Some(started.elapsed().as_millis() as u32),
                        tcp: true,
                        udp: udp_ok,
                        ipv4: true,
                        ipv6: s5.allow_ipv6,
                        encrypted: false,
                        remote_dns: s5.remote_dns,
                        failure_class: None,
                        error: None,
                    }
                }
                Err(e) => ProbeNodeResponse::err(false, Some(e.failure_class()), e.to_string()),
            }
        }
        NodeKind::HttpProxy(hp) => {
            let sa = match resolve_probe_addr(&hp.host, hp.port, hp.allow_ipv6).await {
                Ok(sa) => sa,
                Err(msg) => {
                    return ProbeNodeResponse::err(false, Some(FailureClass::NodeUnavailable), msg)
                }
            };
            let auth = hp.username.as_deref().map(|u| ProxyAuth {
                username: u,
                password: hp
                    .password_ref
                    .as_deref()
                    .and_then(|r| secrets.get(r))
                    .map(|v| v.expose())
                    .unwrap_or(""),
                allow_plaintext_auth: hp.allow_insecure_plaintext_auth,
            });
            match http_connect(
                sa,
                &ProxyTarget::SocketAddr(probe_target_v4),
                auth,
                timeout,
                protector,
            )
            .await
            {
                Ok(_) => ProbeNodeResponse {
                    ok: true,
                    rtt_ms: Some(started.elapsed().as_millis() as u32),
                    tcp: true,
                    udp: false,
                    ipv4: true,
                    ipv6: hp.allow_ipv6,
                    encrypted: false,
                    remote_dns: true,
                    failure_class: None,
                    error: None,
                },
                Err(e) => ProbeNodeResponse::err(false, Some(e.failure_class()), e.to_string()),
            }
        }
        NodeKind::HttpsProxy(hsp) => {
            let sa = match resolve_probe_addr(&hsp.host, hsp.port, hsp.allow_ipv6).await {
                Ok(sa) => sa,
                Err(msg) => {
                    return ProbeNodeResponse::err(true, Some(FailureClass::NodeUnavailable), msg)
                }
            };
            let sni = hsp.sni_override.as_deref().unwrap_or(&hsp.host);
            let auth = hsp.username.as_deref().map(|u| {
                let pw = hsp
                    .password_ref
                    .as_deref()
                    .and_then(|r| secrets.get(r))
                    .map(|v| v.expose())
                    .unwrap_or("");
                (u, pw)
            });
            let target = ProxyTarget::SocketAddr(probe_target_v4);
            let tls = TlsClientProfile::default();
            let first = https_connect(sa, sni, &target, auth, &tls, timeout, protector).await;
            let final_res = match first {
                Ok(s) => Ok(s),
                Err(err)
                    if hsp.allow_classical_curves_fallback
                        && !matches!(err, TransportError::TlsCert(_) | TransportError::Auth(_)) =>
                {
                    let fallback_tls = TlsClientProfile {
                        classical_curves_only: true,
                        extra_roots_pem: Vec::new(),
                    };
                    https_connect(sa, sni, &target, auth, &fallback_tls, timeout, protector).await
                }
                Err(err) => Err(err),
            };
            match final_res {
                Ok(_) => ProbeNodeResponse {
                    ok: true,
                    rtt_ms: Some(started.elapsed().as_millis() as u32),
                    tcp: true,
                    udp: false,
                    ipv4: true,
                    ipv6: hsp.allow_ipv6,
                    encrypted: true,
                    remote_dns: true,
                    failure_class: None,
                    error: None,
                },
                Err(e) => ProbeNodeResponse::err(true, Some(e.failure_class()), e.to_string()),
            }
        }
    }
}
