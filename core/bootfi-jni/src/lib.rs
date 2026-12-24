//! JNI boundary between Android Kotlin service (`org.bootfi.android.nativebridge.NativeEngine`)
//! and the Rust BootFI core. Every entry point is panic-shielded and multi-session safe.

#[cfg(not(unix))]
use bootfi_engine::create_channel_tun_pair;
use bootfi_engine::{
    BootfiSession, BootfiSessionConfig, BootfiSessionHandle, EventSink, OwnerResolver, TunHandle,
};
use bootfi_model::{
    is_private_or_lan_ip, strip_own_package_from_allow_list, validate_profile, AppOwner,
    AvailabilityDiagMode, AvailabilityDiagReport, AvailabilityDiagRequest, AvailabilityDiagSummary,
    DiagnosticSnapshot, EngineEvent, EngineEventKind, FailureClass, LocalCompatProfile,
    NetworkState, NodeConfig, NodeKind, NodeServiceCheck, PreviewRouteRequest,
    PreviewRouteResponse, PreviewScopeStatus, PreviewSource, ProfileConfig, SecretBundle,
    SessionId, TcpDesyncMode, TransportProto, SUPPORTED_PREVIEW_SCHEMA_VERSION,
};
use bootfi_transport::{
    build_dns_query, build_ws_relay_request_path, candidate_gateway_ips_with_overrides,
    cloudflare_relay_edge_fallbacks, connect_tcp_protected, connect_tcp_protected_with_opts,
    connect_tls_stream, discover_reachable_cloudflare_edge, discover_reachable_google_gfe_ip,
    discover_reachable_whatsapp_vip_ip, extract_dns_answers, http_connect, https_connect,
    is_cloudflare_discord_eligible_host, is_google_gfe_eligible_host,
    is_same_whatsapp_blocked_prefix, is_whatsapp_chat_host, is_whatsapp_mmx_eligible_host,
    parse_telegram_ws_relay_url, prioritize_distinct_prefix_ips, probe_cf_proxy_for_dc,
    probe_dns_tunnel, probe_proxy_pool_with_secrets, probe_telegram_ws_e2e_over_stream,
    probe_tls_body_20kb, probe_tls_http_l7, probe_wasm_transport, probe_wss_relay,
    probe_xdrive_relay_with_secrets, probe_xhttp_relay, resolve_dns_doh_with_desync_fallback,
    resolve_sni_override_mode, resolve_strategy, run_availability_diagnostics_with_progress,
    run_availability_diagnostics_with_secrets, socks5_connect, socks5_udp_associate, strategy_name,
    strategy_tcp_mss, strategy_tcp_window_clamp, whatsapp_chat_fallback_addrs,
    DesyncFirstWriteStream, DesyncStrategy, DiagProgressSink, L7ProbeSpec, MaybeDesyncStream,
    ProxyAuth, ProxyTarget, SharedProtector, SocketProtector, TelegramWsStream, TlsClientProfile,
    TransportError, WireGuardTunnel, CLOUDFLARE_ALT_HTTPS_PORTS, WAVE1_STRATEGIES,
    WAVE2_STRATEGIES,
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
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::runtime::Runtime;
use tokio::sync::oneshot;

static NEXT_SESSION_ID: AtomicU64 = AtomicU64::new(1);
static REGISTRY: OnceLock<Mutex<HashMap<SessionId, Arc<RunningSession>>>> = OnceLock::new();
static ACTIVE_DIAG_CANCEL: OnceLock<Mutex<Option<Arc<AtomicBool>>>> = OnceLock::new();

fn registry() -> &'static Mutex<HashMap<SessionId, Arc<RunningSession>>> {
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

fn diag_cancel_slot() -> &'static Mutex<Option<Arc<AtomicBool>>> {
    ACTIVE_DIAG_CANCEL.get_or_init(|| Mutex::new(None))
}

fn pending_diag_cancel() -> &'static Mutex<Option<std::time::Instant>> {
    static SLOT: std::sync::OnceLock<Mutex<Option<std::time::Instant>>> =
        std::sync::OnceLock::new();
    SLOT.get_or_init(|| Mutex::new(None))
}

fn clear_diag_cancel_if_same(flag: &Arc<AtomicBool>) {
    let mut slot = diag_cancel_slot().lock();
    if slot.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, flag)) {
        *slot = None;
    }
}

struct DiagCancelGuard(Arc<AtomicBool>);

impl Drop for DiagCancelGuard {
    fn drop(&mut self) {
        clear_diag_cancel_if_same(&self.0);
    }
}

struct BoundedRuntime(Option<Runtime>);

impl BoundedRuntime {
    fn new(rt: Runtime) -> Self {
        Self(Some(rt))
    }

    fn block_on<F: std::future::Future>(&self, fut: F) -> F::Output {
        match &self.0 {
            Some(rt) => rt.block_on(fut),
            None => unreachable!("BoundedRuntime already shut down"),
        }
    }

    fn shutdown_timeout(&mut self, timeout: Duration) {
        if let Some(rt) = self.0.take() {
            if tokio::runtime::Handle::try_current().is_ok() {
                rt.shutdown_background();
            } else {
                rt.shutdown_timeout(timeout);
            }
        }
    }
}

impl Drop for BoundedRuntime {
    fn drop(&mut self) {
        self.shutdown_timeout(Duration::from_secs(1));
    }
}

struct RunningSession {
    runtime: BoundedRuntime,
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    service_checks: Vec<NodeServiceCheck>,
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
            service_checks: Vec::new(),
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
    fn emit_raw_event_json(&self, json: &str) {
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
    let java_str = env.get_string(s).map_err(|e| {
        clear_jni_exception(env);
        format!("JNI string read error: {e}")
    })?;
    Ok(java_str.into())
}

fn read_secret_jstring(
    env: &mut JNIEnv<'_>,
    s: &JString<'_>,
) -> Result<zeroize::Zeroizing<String>, String> {
    read_jstring(env, s).map(zeroize::Zeroizing::new)
}

fn new_jstring<'local>(env: &mut JNIEnv<'local>, text: &str) -> JString<'local> {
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

fn lookup_session(sid: SessionId) -> Result<Arc<RunningSession>, String> {
    registry()
        .lock()
        .get(&sid)
        .cloned()
        .ok_or_else(|| format!("Session {sid} not active"))
}

#[no_mangle]
pub extern "system" fn Java_org_bootfi_android_nativebridge_NativeEngine_nativePreviewRoute<
    'local,
>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    session_id: jlong,
    request_json: JString<'local>,
) -> JString<'local> {
    let result = catch_unwind(AssertUnwindSafe(|| -> Result<String, String> {
        let req_str = read_jstring(&mut env, &request_json)?;
        let req: PreviewRouteRequest =
            serde_json::from_str(&req_str).map_err(|e| format!("invalid preview request: {e}"))?;
        let resp = if session_id > 0 && req.source == PreviewSource::ActiveSession {
            let sess = lookup_session(session_id as u64)?;
            sess.runtime.block_on(async {
                tokio::time::timeout(Duration::from_secs(5), sess.handle.preview_route(req))
                    .await
                    .map_err(|_| "preview_route timed out".to_string())?
            })?
        } else {
            let prof = req
                .profile
                .as_ref()
                .ok_or_else(|| "missing_draft_profile".to_string())?;
            let clean = strip_own_package_from_allow_list(prof, &req.own_package_name);
            bootfi_policy::preview_route_static(&req, &clean)
        };
        serde_json::to_string(&resp).map_err(|e| e.to_string())
    }));

    let json = match result {
        Ok(Ok(s)) => s,
        Ok(Err(msg)) => {
            let err_resp = PreviewRouteResponse {
                preview_schema_version: SUPPORTED_PREVIEW_SCHEMA_VERSION,
                ok: false,
                error: Some(msg),
                scope_status: PreviewScopeStatus::CapturedByVpn,
                policy_decision: "unavailable".to_string(),
                eligible_node_ids: Vec::new(),
                selected_node_id: None,
                reason_code: "preview_unavailable".to_string(),
                evidence: "none".to_string(),
                policy_version: 0,
                network_generation: 0,
                profile_revision: 0,
                matched_profile_id: None,
                matched_rule_id: None,
                effective_dns: None,
                precedence_winner: None,
                limitations: vec!["preview_unavailable".to_string()],
            };
            serde_json::to_string(&err_resp).unwrap_or_else(|_| "{\"ok\":false}".to_string())
        }
        Err(_) => "{\"ok\":false,\"reason_code\":\"native_panic\"}".to_string(),
    };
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
        let sec_str = read_secret_jstring(&mut env, &secrets_json)?;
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

        let jvm = env.get_java_vm().map_err(|e| {
            clear_jni_exception(&mut env);
            format!("Failed to get JavaVM: {e}")
        })?;
        let callback_ref = env.new_global_ref(callbacks).map_err(|e| {
            clear_jni_exception(&mut env);
            format!("Failed to retain JNI callback ref: {e}")
        })?;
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
            tun_client_ipv4: IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)),
            tun_dns_ip: IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2)),
            tun_dns_ipv6: Some(IpAddr::V6(std::net::Ipv6Addr::new(
                0xfd00, 0xb007, 0, 0, 0, 0, 0, 2,
            ))),
            direct_dns_server: None,
            wg_dns_server: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53)),
            max_flows: 256,
            max_total_queue_bytes: 32 * 1024 * 1024,
            connect_timeout: Duration::from_secs(6),
            tls_extra_roots_pem: Vec::new(),
            connect_addr_map: HashMap::new(),
            pcap_capture_enabled: false,
            pcap_redact_payload: true,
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
                runtime: BoundedRuntime::new(runtime),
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
        let sec_str = read_secret_jstring(&mut env, &secrets_json)?;
        let pkg_str = read_jstring(&mut env, &own_package)?;

        let raw_profile: ProfileConfig =
            serde_json::from_str(&cfg_str).map_err(|e| format!("Invalid profile JSON: {e}"))?;
        let profile = strip_own_package_from_allow_list(&raw_profile, &pkg_str);
        let secrets: SecretBundle =
            serde_json::from_str(&sec_str).map_err(|e| format!("Invalid secrets JSON: {e}"))?;

        let sess = lookup_session(session_id as u64)?;
        sess.runtime.block_on(async {
            tokio::time::timeout(
                Duration::from_secs(5),
                sess.handle.update_policy(profile, secrets),
            )
            .await
            .map_err(|_| "update_policy timed out".to_string())?
        })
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
            .block_on(async {
                tokio::time::timeout(
                    Duration::from_secs(5),
                    sess.handle.notify_network_change(net_state),
                )
                .await
            })
            .is_ok_and(|r| r.is_ok())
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
        match Arc::try_unwrap(sess_arc) {
            Ok(mut sess) => sess.runtime.shutdown_timeout(Duration::from_secs(1)),
            Err(shared_arc) => {
                let _ = std::thread::spawn(move || {
                    let deadline = std::time::Instant::now() + Duration::from_secs(1);
                    let mut cur = shared_arc;
                    while std::time::Instant::now() < deadline {
                        match Arc::try_unwrap(cur) {
                            Ok(mut sess) => {
                                sess.runtime.shutdown_timeout(Duration::from_secs(1));
                                return;
                            }
                            Err(again) => {
                                cur = again;
                                std::thread::sleep(Duration::from_millis(20));
                            }
                        }
                    }
                    drop(cur);
                });
            }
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
        let snap = sess.runtime.block_on(async {
            tokio::time::timeout(Duration::from_secs(5), sess.handle.status())
                .await
                .map_err(|_| "status timed out".to_string())?
        })?;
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
        let snap = sess.runtime.block_on(async {
            tokio::time::timeout(Duration::from_secs(5), sess.handle.status())
                .await
                .map_err(|_| "status timed out".to_string())?
        })?;
        serde_json::to_string_pretty(&snap).map_err(|e| e.to_string())
    }));

    let json = match res {
        Ok(Ok(s)) => s,
        _ => "{\"active\":false,\"note\":\"no active session\"}".to_string(),
    };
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
    let res = catch_unwind(AssertUnwindSafe(|| -> Result<Option<Vec<u8>>, String> {
        let sess = lookup_session(session_id as u64)?;
        sess.runtime.block_on(async {
            tokio::time::timeout(Duration::from_secs(5), sess.handle.export_pcap())
                .await
                .map_err(|_| "export_pcap timed out".to_string())?
        })
    }));
    match res {
        Ok(Ok(Some(bytes))) => match env.byte_array_from_slice(&bytes) {
            Ok(arr) => arr.into_raw(),
            Err(_) => std::ptr::null_mut(),
        },
        _ => std::ptr::null_mut(),
    }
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
        let Ok(node) = serde_json::from_str::<NodeConfig>(&node_str) else {
            return ProbeNodeResponse::err(false, None, "Malformed node configuration");
        };
        let Ok(secrets) = serde_json::from_str::<SecretBundle>(&sec_str) else {
            return ProbeNodeResponse::err(false, None, "Malformed secrets bundle");
        };
        let Ok(jvm) = env.get_java_vm() else {
            clear_jni_exception(&mut env);
            return ProbeNodeResponse::err(false, None, "Missing JavaVM");
        };
        let Ok(callback_ref) = env.new_global_ref(callbacks) else {
            clear_jni_exception(&mut env);
            return ProbeNodeResponse::err(false, None, "Failed to retain callback ref");
        };
        let protector: SharedProtector = Arc::new(JniCallbacksBridge { jvm, callback_ref });
        let Ok(rt) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            return ProbeNodeResponse::err(false, None, "Probe runtime init failed");
        };

        let out = rt.block_on(async move { probe_node_async(&node, &secrets, protector).await });
        rt.shutdown_timeout(Duration::from_millis(250));
        out
    }));

    let resp = res.unwrap_or_else(|_| {
        ProbeNodeResponse::err(false, None, "native panic prevented during node probe")
    });
    let json = serde_json::to_string(&resp).unwrap_or_else(|_| "{\"ok\":false}".to_string());
    new_jstring(&mut env, &json)
}

fn diag_error_report(mode: AvailabilityDiagMode, msg: impl Into<String>) -> AvailabilityDiagReport {
    AvailabilityDiagReport {
        ok: false,
        mode,
        elapsed_ms: 0,
        summary: AvailabilityDiagSummary {
            verdict_code: "error".to_string(),
            ..AvailabilityDiagSummary::default()
        },
        targets: Vec::new(),
        error: Some(msg.into()),
    }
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

fn execute_diagnostics_jni<'local>(
    mut env: JNIEnv<'local>,
    request_json: JString<'local>,
    secrets_json: Option<JString<'local>>,
    callbacks: JObject<'local>,
) -> JString<'local> {
    let cancel_flag = Arc::new(AtomicBool::new(false));
    {
        let mut slot = diag_cancel_slot().lock();
        if let Some(ts) = pending_diag_cancel().lock().take() {
            if ts.elapsed() <= Duration::from_secs(1) {
                cancel_flag.store(true, Ordering::Relaxed);
            }
        }
        if let Some(prev) = slot.replace(Arc::clone(&cancel_flag)) {
            prev.store(true, Ordering::Relaxed);
        }
    }
    let _cancel_guard = DiagCancelGuard(Arc::clone(&cancel_flag));
    let res = catch_unwind(AssertUnwindSafe(|| -> AvailabilityDiagReport {
        let Ok(req_str) = read_jstring(&mut env, &request_json) else {
            return diag_error_report(AvailabilityDiagMode::Quick, "Invalid request JSON string");
        };
        let Ok(req) = serde_json::from_str::<AvailabilityDiagRequest>(&req_str) else {
            return diag_error_report(
                AvailabilityDiagMode::Quick,
                "Malformed availability diagnostics request",
            );
        };
        let secrets = match secrets_json {
            Some(sj) => {
                let Ok(sec_str) = read_secret_jstring(&mut env, &sj) else {
                    return diag_error_report(req.mode, "Invalid secrets JSON string");
                };
                match serde_json::from_str::<SecretBundle>(&sec_str) {
                    Ok(bundle) => bundle,
                    Err(_) => return diag_error_report(req.mode, "Malformed secrets bundle"),
                }
            }
            None => SecretBundle::default(),
        };
        let mode = req.mode;
        let Ok(jvm) = env.get_java_vm() else {
            clear_jni_exception(&mut env);
            return diag_error_report(mode, "Missing JavaVM");
        };
        let Ok(callback_ref) = env.new_global_ref(callbacks) else {
            clear_jni_exception(&mut env);
            return diag_error_report(mode, "Failed to retain callback ref");
        };
        let bridge = Arc::new(JniCallbacksBridge { jvm, callback_ref });
        let protector: SharedProtector = bridge.clone();
        let progress_bridge = Arc::clone(&bridge);
        let sink: DiagProgressSink = Arc::new(move |ev| {
            if let Ok(json) = serde_json::to_string(&ev) {
                progress_bridge.emit_raw_event_json(&json);
            }
        });
        let Ok(rt) = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
        else {
            return diag_error_report(mode, "Diagnostics runtime init failed");
        };

        let flag_for_run = Arc::clone(&cancel_flag);
        let report = rt.block_on(async move {
            if secrets.secrets.is_empty() {
                run_availability_diagnostics_with_progress(
                    &req,
                    protector,
                    Some(sink),
                    flag_for_run,
                )
                .await
            } else {
                run_availability_diagnostics_with_secrets(
                    &req,
                    &secrets,
                    protector,
                    Some(sink),
                    flag_for_run,
                )
                .await
            }
        });
        rt.shutdown_timeout(Duration::from_millis(250));
        report
    }));

    let report = res.unwrap_or_else(|_| {
        diag_error_report(
            AvailabilityDiagMode::Quick,
            "native panic prevented during availability diagnostics",
        )
    });
    let json = serde_json::to_string(&report).unwrap_or_else(|_| {
        "{\"ok\":false,\"mode\":\"quick\",\"elapsed_ms\":0,\"summary\":{\"base_internet_ok\":false,\"quic_blocked\":false,\"telegram_ip_blocked\":false,\"direct_ok_count\":0,\"bypass_ok_count\":0,\"blocked_count\":0,\"verdict_code\":\"error\"},\"targets\":[]}".to_string()
    });
    new_jstring(&mut env, &json)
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

async fn resolve_probe_addr(host: &str, port: u16, allow_ipv6: bool) -> Result<SocketAddr, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        if ip.is_ipv6() && !allow_ipv6 {
            return Err(format!("IPv6 disabled for {host}"));
        }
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

async fn query_doh_endpoints_concurrently(
    host: &str,
    endpoints: &[([u8; 4], &'static str)],
    tls_profile: &TlsClientProfile,
    timeout: Duration,
    protector: &SharedProtector,
) -> Vec<IpAddr> {
    let mut set = tokio::task::JoinSet::new();
    for &(octets, doh_host) in endpoints {
        let sa = SocketAddr::new(IpAddr::V4(Ipv4Addr::from(octets)), 443);
        for qtype in [1u16, 28u16] {
            let Ok(q) = build_dns_query(0x3a19, host, qtype) else {
                continue;
            };
            let tls_c = tls_profile.clone();
            let prot_c = Arc::clone(protector);
            set.spawn(async move {
                let mut ips_out = Vec::with_capacity(4);
                if let Ok(resp) = resolve_dns_doh_with_desync_fallback(
                    sa,
                    doh_host,
                    "/dns-query",
                    &q,
                    &tls_c,
                    timeout,
                    prot_c.as_ref(),
                )
                .await
                {
                    if let Some((ips, _)) = extract_dns_answers(&resp) {
                        for ip in ips {
                            if !is_private_or_lan_ip(ip) && !ips_out.contains(&ip) {
                                ips_out.push(ip);
                            }
                        }
                    }
                }
                ips_out
            });
        }
    }
    let mut out = Vec::with_capacity(8);
    while let Some(joined) = set.join_next().await {
        if let Ok(ips) = joined {
            for ip in ips {
                if !out.contains(&ip) {
                    out.push(ip);
                }
            }
        }
    }
    out
}

async fn resolve_host_ips_protected_doh(
    host: &str,
    tls_profile: &TlsClientProfile,
    protector: &SharedProtector,
) -> Vec<IpAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_private_or_lan_ip(ip) {
            return Vec::new();
        }
        return vec![ip];
    }
    const PRIMARY_DOH: [([u8; 4], &str); 4] = [
        ([9, 9, 9, 9], "dns.quad9.net"),
        ([1, 1, 1, 1], "one.one.one.one"),
        ([8, 8, 8, 8], "dns.google"),
        ([94, 140, 14, 140], "unfiltered.adguard-dns.com"),
    ];
    const SECONDARY_DOH: [([u8; 4], &str); 4] = [
        ([194, 242, 2, 2], "dns.mullvad.net"),
        ([208, 67, 222, 222], "dns.opendns.com"),
        ([149, 112, 112, 112], "dns.quad9.net"),
        ([94, 140, 15, 15], "unfiltered.adguard-dns.com"),
    ];
    let timeout = Duration::from_millis(1200);
    let mut out =
        query_doh_endpoints_concurrently(host, &PRIMARY_DOH, tls_profile, timeout, protector).await;
    if out.is_empty() {
        out =
            query_doh_endpoints_concurrently(host, &SECONDARY_DOH, tls_profile, timeout, protector)
                .await;
    }
    if out.is_empty() {
        if let Ok(Ok(addrs)) =
            tokio::time::timeout(timeout, tokio::net::lookup_host((host, 443))).await
        {
            for sa in addrs {
                let ip = sa.ip();
                if !is_private_or_lan_ip(ip) && !out.contains(&ip) {
                    out.push(ip);
                }
            }
        }
    }
    prioritize_distinct_prefix_ips(out, &[], 6)
}

async fn resolve_host_protected_doh(
    host: &str,
    tls_profile: &TlsClientProfile,
    protector: &SharedProtector,
) -> Option<IpAddr> {
    resolve_host_ips_protected_doh(host, tls_profile, protector)
        .await
        .into_iter()
        .next()
}

struct CompatServiceProbeTarget {
    ip: IpAddr,
    port: u16,
    host: String,
    compat: LocalCompatProfile,
    strategy: Option<DesyncStrategy>,
    check_body: bool,
    check_ws: bool,
}

async fn test_single_compat_service_attempt(
    req: CompatServiceProbeTarget,
    tls_profile: &TlsClientProfile,
    protector: &dyn SocketProtector,
) -> Result<u32, String> {
    let started = Instant::now();
    let timeout = Duration::from_millis(2200);
    let mss = req.strategy.and_then(|s| strategy_tcp_mss(s, &req.compat));
    let win_clamp = req.strategy.and_then(strategy_tcp_window_clamp);
    let tcp = connect_tcp_protected_with_opts(
        SocketAddr::new(req.ip, req.port),
        timeout,
        protector,
        true,
        mss,
        win_clamp,
    )
    .await
    .map_err(|e| e.to_string())?;

    let maybe_stream = match req.strategy {
        Some(strat) => MaybeDesyncStream::Desync(Box::new(DesyncFirstWriteStream::with_strategy(
            tcp, req.compat, strat,
        ))),
        None => MaybeDesyncStream::Plain(tcp),
    };
    let mut tls = connect_tls_stream(maybe_stream, &req.host, tls_profile, timeout)
        .await
        .map_err(|e| e.to_string())?;

    if req.host.eq_ignore_ascii_case("gateway.discord.gg") {
        let l7 = L7ProbeSpec {
            http_path: "/".to_string(),
            ok_http_statuses: vec![101],
            geo_block_markers: Vec::new(),
            check_geo_block: false,
            check_body_20kb: false,
        };
        let out = probe_tls_http_l7(&mut tls, &req.host, &l7, Duration::from_millis(2200)).await;
        if !out.ok {
            return Err(out.detail);
        }
    } else if req.check_body {
        let (ok, kb) = probe_tls_body_20kb(&mut tls, &req.host, Duration::from_millis(2200)).await;
        if !ok {
            return Err(format!("Body stalled at {kb} KB"));
        }
    } else if !req.check_ws && req.host.eq_ignore_ascii_case("mmg.whatsapp.net") {
        let l7 = L7ProbeSpec {
            http_path: "/".to_string(),
            ok_http_statuses: vec![200, 301, 302, 400, 401, 403, 404, 405, 410],
            geo_block_markers: Vec::new(),
            check_geo_block: false,
            check_body_20kb: false,
        };
        let out = probe_tls_http_l7(&mut tls, &req.host, &l7, Duration::from_millis(2200)).await;
        if !out.ok {
            return Err(out.detail);
        }
    }
    if req.check_ws {
        let dc_id = if req.host.contains('4') { 4u8 } else { 2u8 };
        probe_telegram_ws_e2e_over_stream(&mut tls, &req.host, "/apiws", None, dc_id, timeout)
            .await
            .map_err(|e| format!("WS+MTProto check failed ({e})"))?;
    }
    Ok(started.elapsed().as_millis() as u32)
}

#[allow(clippy::too_many_arguments)]
async fn run_compat_strategy_wave(
    ip: IpAddr,
    port: u16,
    host: &str,
    compat: &LocalCompatProfile,
    check_body: bool,
    wave: &[DesyncStrategy],
    tls_profile: &TlsClientProfile,
    protector: &SharedProtector,
) -> Result<(DesyncStrategy, u32), String> {
    let mut set = tokio::task::JoinSet::new();
    for &strat in wave {
        let host_c = host.to_string();
        let compat_c = compat.clone();
        let tls_c = tls_profile.clone();
        let prot_c = Arc::clone(protector);
        set.spawn(async move {
            let res = test_single_compat_service_attempt(
                CompatServiceProbeTarget {
                    ip,
                    port,
                    host: host_c,
                    compat: compat_c,
                    strategy: Some(strat),
                    check_body,
                    check_ws: false,
                },
                &tls_c,
                prot_c.as_ref(),
            )
            .await;
            (strat, res)
        });
    }
    let mut last_err = "TLS blocked".to_string();
    while let Some(joined) = set.join_next().await {
        if let Ok((strat, res)) = joined {
            match res {
                Ok(rtt) => {
                    set.abort_all();
                    return Ok((strat, rtt));
                }
                Err(e) => last_err = e,
            }
        }
    }
    Err(last_err)
}

async fn probe_compat_service(
    service: &str,
    host: &str,
    check_body: bool,
    check_ws: bool,
    compat: &LocalCompatProfile,
    protector: SharedProtector,
) -> NodeServiceCheck {
    let tls_profile = TlsClientProfile {
        alpn_http11: true,
        ..TlsClientProfile::default()
    };
    let mode_override =
        resolve_sni_override_mode(Some(host), &compat.sni_strategy_map).or_else(|| {
            if check_ws {
                compat
                    .sni_strategy_map
                    .iter()
                    .find(|(k, _)| k.trim().eq_ignore_ascii_case("telegram"))
                    .map(|(_, &m)| m)
            } else {
                None
            }
        });
    let effective_mode = mode_override.unwrap_or(compat.desync_mode);

    let candidate_strategies: Vec<DesyncStrategy> = if effective_mode == TcpDesyncMode::Auto {
        WAVE1_STRATEGIES.to_vec()
    } else {
        vec![resolve_strategy(effective_mode, None)]
    };

    if check_ws {
        let candidate_ips = candidate_gateway_ips_with_overrides(
            2,
            IpAddr::V4(Ipv4Addr::new(149, 154, 167, 220)),
            &compat.telegram_dc_ips,
        );
        let mut domains = TelegramWsStream::candidate_domains(2, false);
        domains.truncate(2);
        let mut last_err = "Telegram WS unreachable".to_string();
        let ws_deadline = tokio::time::Instant::now() + Duration::from_secs(7);
        for ip in candidate_ips.into_iter().take(2) {
            if tokio::time::Instant::now() >= ws_deadline {
                break;
            }
            if connect_tcp_protected(
                SocketAddr::new(ip, 443),
                Duration::from_millis(1200),
                protector.as_ref(),
                true,
            )
            .await
            .is_err()
            {
                last_err = format!("TCP 443 unreachable ({ip})");
                continue;
            }
            for dom in &domains {
                let rem = ws_deadline.saturating_duration_since(tokio::time::Instant::now());
                if rem.is_zero() {
                    break;
                }
                // Try direct TLS first before desync strategies.
                if let Ok(rtt) = test_single_compat_service_attempt(
                    CompatServiceProbeTarget {
                        ip,
                        port: 443,
                        host: dom.clone(),
                        compat: compat.clone(),
                        strategy: None,
                        check_body: false,
                        check_ws: true,
                    },
                    &tls_profile,
                    protector.as_ref(),
                )
                .await
                {
                    return NodeServiceCheck {
                        service: service.to_string(),
                        host: dom.clone(),
                        ok: true,
                        rtt_ms: Some(rtt),
                        strategy: Some("direct".to_string()),
                        detail: Some(format!("WS 101 + MTProto OK ({ip})")),
                    };
                }
                let wave_rem = ws_deadline.saturating_duration_since(tokio::time::Instant::now());
                if wave_rem.is_zero() {
                    break;
                }
                let mut set = tokio::task::JoinSet::new();
                for &strat in &candidate_strategies {
                    let dom_c = dom.clone();
                    let compat_c = compat.clone();
                    let tls_c = tls_profile.clone();
                    let prot_c = Arc::clone(&protector);
                    set.spawn(async move {
                        let res = test_single_compat_service_attempt(
                            CompatServiceProbeTarget {
                                ip,
                                port: 443,
                                host: dom_c,
                                compat: compat_c,
                                strategy: Some(strat),
                                check_body: false,
                                check_ws: true,
                            },
                            &tls_c,
                            prot_c.as_ref(),
                        )
                        .await;
                        (strat, res)
                    });
                }
                while !set.is_empty() {
                    let step_rem =
                        ws_deadline.saturating_duration_since(tokio::time::Instant::now());
                    if step_rem.is_zero() {
                        set.abort_all();
                        break;
                    }
                    match tokio::time::timeout(step_rem, set.join_next()).await {
                        Ok(Some(Ok((strat, Ok(rtt))))) => {
                            set.abort_all();
                            return NodeServiceCheck {
                                service: service.to_string(),
                                host: dom.clone(),
                                ok: true,
                                rtt_ms: Some(rtt),
                                strategy: Some(strategy_name(strat).to_string()),
                                detail: Some(format!("WS 101 + MTProto OK ({ip})")),
                            };
                        }
                        Ok(Some(Ok((_, Err(e))))) => last_err = e,
                        Ok(Some(Err(_))) => continue,
                        Ok(None) | Err(_) => {
                            set.abort_all();
                            break;
                        }
                    }
                }
            }
        }
        if let Some(relay) = compat
            .telegram_ws_relay_url
            .as_deref()
            .and_then(parse_telegram_ws_relay_url)
        {
            let mut relay_ips = Vec::new();
            if let Some(ip) =
                resolve_host_protected_doh(&relay.host, &tls_profile, &protector).await
            {
                relay_ips.push(ip);
            }
            for edge_ip in cloudflare_relay_edge_fallbacks(&relay.host, &relay_ips) {
                if !relay_ips.contains(&edge_ip) {
                    relay_ips.push(edge_ip);
                }
            }
            let relay_path = build_ws_relay_request_path(&relay.base_path, &domains[0]);
            for ip in relay_ips.into_iter().take(3) {
                for strat_opt in std::iter::once(None)
                    .chain(candidate_strategies.iter().copied().take(4).map(Some))
                {
                    let started = Instant::now();
                    let timeout = Duration::from_millis(2000);
                    let mss = strat_opt.and_then(|s| strategy_tcp_mss(s, compat));
                    let win_clamp = strat_opt.and_then(strategy_tcp_window_clamp);
                    let Ok(tcp) = connect_tcp_protected_with_opts(
                        SocketAddr::new(ip, relay.port),
                        timeout,
                        protector.as_ref(),
                        true,
                        mss,
                        win_clamp,
                    )
                    .await
                    else {
                        break;
                    };
                    if relay.use_tls {
                        let maybe = match strat_opt {
                            Some(strat) => MaybeDesyncStream::Desync(Box::new(
                                DesyncFirstWriteStream::with_strategy(tcp, compat.clone(), strat),
                            )),
                            None => MaybeDesyncStream::Plain(tcp),
                        };
                        if let Ok(mut tls) =
                            connect_tls_stream(maybe, &relay.host, &tls_profile, timeout).await
                        {
                            if probe_telegram_ws_e2e_over_stream(
                                &mut tls,
                                &relay.host,
                                &relay_path,
                                Some(&domains[0]),
                                2,
                                timeout,
                            )
                            .await
                            .is_ok()
                            {
                                return NodeServiceCheck {
                                    service: service.to_string(),
                                    host: relay.host.clone(),
                                    ok: true,
                                    rtt_ms: Some(started.elapsed().as_millis() as u32),
                                    strategy: Some(
                                        strat_opt
                                            .map(|s| format!("ws_relay+{}", strategy_name(s)))
                                            .unwrap_or_else(|| "ws_relay".to_string()),
                                    ),
                                    detail: Some(format!("WS Relay 101 + MTProto OK ({ip})")),
                                };
                            }
                        }
                    } else {
                        let mut tcp = tcp;
                        if probe_telegram_ws_e2e_over_stream(
                            &mut tcp,
                            &relay.host,
                            &relay_path,
                            Some(&domains[0]),
                            2,
                            timeout,
                        )
                        .await
                        .is_ok()
                        {
                            return NodeServiceCheck {
                                service: service.to_string(),
                                host: relay.host.clone(),
                                ok: true,
                                rtt_ms: Some(started.elapsed().as_millis() as u32),
                                strategy: Some("ws_relay_http".to_string()),
                                detail: Some(format!("WS Relay 101 + MTProto OK ({ip})")),
                            };
                        }
                    }
                }
            }
        }
        if compat.telegram_cf_proxy_enabled {
            if let Some(hit) = probe_cf_proxy_for_dc(
                2,
                compat,
                &tls_profile,
                Duration::from_millis(2200),
                protector.as_ref(),
            )
            .await
            {
                let strat_label = match hit.strategy {
                    Some(s) => format!("cf_ws{}+{}", hit.port, strategy_name(s)),
                    None => format!("cf_ws{}", hit.port),
                };
                let transport_tag = if hit.use_tls {
                    format!("WSS/{}", hit.port)
                } else {
                    format!("WS/{}", hit.port)
                };
                return NodeServiceCheck {
                    service: service.to_string(),
                    host: hit.host,
                    ok: true,
                    rtt_ms: Some(hit.rtt_ms),
                    strategy: Some(strat_label),
                    detail: Some(format!(
                        "CF Proxy {} 101 + MTProto OK ({} @ {})",
                        transport_tag, hit.domain, hit.edge_ip
                    )),
                };
            }
        }
        return NodeServiceCheck {
            service: service.to_string(),
            host: host.to_string(),
            ok: false,
            rtt_ms: None,
            strategy: None,
            detail: Some(last_err),
        };
    }

    let ips = resolve_host_ips_protected_doh(host, &tls_profile, &protector).await;
    if ips.is_empty() {
        return NodeServiceCheck {
            service: service.to_string(),
            host: host.to_string(),
            ok: false,
            rtt_ms: None,
            strategy: None,
            detail: Some("DNS lookup failed".to_string()),
        };
    }

    let mut reachable_ip = race_tcp_443(&ips, Duration::from_millis(1500), &protector).await;
    let mut probe_port: u16 = 443;
    let mut used_gfe_fallback = false;
    let mut used_wa_vip_fallback = false;
    if reachable_ip.is_none() {
        if is_google_gfe_eligible_host(host) {
            reachable_ip = discover_reachable_google_gfe_ip(
                ips[0],
                443,
                &[],
                Duration::from_millis(1600),
                Arc::clone(&protector),
            )
            .await;
            if reachable_ip.is_some() {
                used_gfe_fallback = true;
            }
        } else if is_whatsapp_mmx_eligible_host(host) {
            reachable_ip = discover_reachable_whatsapp_vip_ip(
                &ips,
                443,
                &[],
                Duration::from_millis(1800),
                Arc::clone(&protector),
            )
            .await;
            if reachable_ip.is_some() {
                used_wa_vip_fallback = true;
            }
        } else if is_cloudflare_discord_eligible_host(host) {
            let cf_edges = discover_reachable_cloudflare_edge(
                Some(ips[0]),
                &CLOUDFLARE_ALT_HTTPS_PORTS,
                Duration::from_millis(1500),
                Arc::clone(&protector),
            )
            .await;
            if let Some(edge) = cf_edges.first().copied() {
                reachable_ip = Some(edge.ip());
                probe_port = edge.port();
            }
        } else if is_whatsapp_chat_host(host) {
            for addr in whatsapp_chat_fallback_addrs(ips[0], 443)
                .into_iter()
                .take(4)
            {
                if connect_tcp_protected(
                    addr,
                    Duration::from_millis(1400),
                    protector.as_ref(),
                    true,
                )
                .await
                .is_ok()
                {
                    reachable_ip = Some(addr.ip());
                    probe_port = addr.port();
                    used_wa_vip_fallback = true;
                    break;
                }
            }
        }
    }
    let ip = reachable_ip.unwrap_or(ips[0]);

    let first_res = probe_compat_service_on_ip(
        service,
        host,
        ip,
        probe_port,
        check_body,
        effective_mode,
        used_gfe_fallback,
        used_wa_vip_fallback,
        compat,
        &tls_profile,
        &protector,
    )
    .await;
    if let Ok(check) = first_res {
        return check;
    }
    let last_err = match first_res {
        Err(e) => e,
        Ok(_) => String::new(),
    };

    let alt_ips: Vec<IpAddr> = ips
        .iter()
        .copied()
        .filter(|&cand| !is_same_whatsapp_blocked_prefix(cand, ip))
        .collect();
    let mut alt_used_wa_vip = false;
    let mut alt_port = 443u16;
    let mut alt_ip = race_tcp_443(&alt_ips, Duration::from_millis(1500), &protector).await;
    if alt_ip.is_none() && is_whatsapp_mmx_eligible_host(host) {
        alt_ip = discover_reachable_whatsapp_vip_ip(
            &[ip],
            443,
            &[],
            Duration::from_millis(1800),
            Arc::clone(&protector),
        )
        .await;
        if alt_ip.is_some() {
            alt_used_wa_vip = true;
        }
    } else if alt_ip.is_none() && is_cloudflare_discord_eligible_host(host) {
        let cf_edges = discover_reachable_cloudflare_edge(
            Some(ip),
            &CLOUDFLARE_ALT_HTTPS_PORTS,
            Duration::from_millis(1500),
            Arc::clone(&protector),
        )
        .await;
        if let Some(edge) = cf_edges.first().copied() {
            alt_ip = Some(edge.ip());
            alt_port = edge.port();
        }
    }
    if let Some(cand_ip) = alt_ip {
        if let Ok(check) = probe_compat_service_on_ip(
            service,
            host,
            cand_ip,
            alt_port,
            check_body,
            effective_mode,
            false,
            alt_used_wa_vip,
            compat,
            &tls_profile,
            &protector,
        )
        .await
        {
            return check;
        }
    }

    NodeServiceCheck {
        service: service.to_string(),
        host: host.to_string(),
        ok: false,
        rtt_ms: None,
        strategy: None,
        detail: Some(last_err),
    }
}

async fn race_tcp_443(
    ips: &[IpAddr],
    timeout: Duration,
    protector: &SharedProtector,
) -> Option<IpAddr> {
    let candidates: Vec<IpAddr> = ips.iter().copied().take(4).collect();
    if candidates.is_empty() {
        return None;
    }
    let mut set = tokio::task::JoinSet::new();
    for cand_ip in candidates {
        let prot_c = Arc::clone(protector);
        set.spawn(async move {
            let ok = connect_tcp_protected(
                SocketAddr::new(cand_ip, 443),
                timeout,
                prot_c.as_ref(),
                true,
            )
            .await
            .is_ok();
            (cand_ip, ok)
        });
    }
    while let Some(joined) = set.join_next().await {
        if let Ok((cand_ip, true)) = joined {
            set.abort_all();
            return Some(cand_ip);
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
async fn probe_compat_service_on_ip(
    service: &str,
    host: &str,
    ip: IpAddr,
    port: u16,
    check_body: bool,
    effective_mode: TcpDesyncMode,
    used_gfe_fallback: bool,
    used_wa_vip_fallback: bool,
    compat: &LocalCompatProfile,
    tls_profile: &TlsClientProfile,
    protector: &SharedProtector,
) -> Result<NodeServiceCheck, String> {
    if effective_mode == TcpDesyncMode::Auto {
        if let Ok(rtt) = test_single_compat_service_attempt(
            CompatServiceProbeTarget {
                ip,
                port,
                host: host.to_string(),
                compat: compat.clone(),
                strategy: None,
                check_body,
                check_ws: false,
            },
            tls_profile,
            protector.as_ref(),
        )
        .await
        {
            return Ok(NodeServiceCheck {
                service: service.to_string(),
                host: host.to_string(),
                ok: true,
                rtt_ms: Some(rtt),
                strategy: Some(if used_gfe_fallback {
                    "gfe_fallback".to_string()
                } else if used_wa_vip_fallback {
                    "wa_vip_fallback".to_string()
                } else {
                    "direct".to_string()
                }),
                detail: Some(if used_gfe_fallback {
                    format!("GFE fallback OK ({ip}:{port})")
                } else if used_wa_vip_fallback {
                    format!("WhatsApp VIP fallback OK ({ip}:{port})")
                } else if port != 443 {
                    format!("Alt port OK ({ip}:{port})")
                } else {
                    "Direct TLS OK".to_string()
                }),
            });
        }

        if let Ok((strat, rtt)) = run_compat_strategy_wave(
            ip,
            port,
            host,
            compat,
            check_body,
            &WAVE1_STRATEGIES,
            tls_profile,
            protector,
        )
        .await
        {
            return Ok(NodeServiceCheck {
                service: service.to_string(),
                host: host.to_string(),
                ok: true,
                rtt_ms: Some(rtt),
                strategy: Some(strategy_name(strat).to_string()),
                detail: Some(format!("Bypassed with {}", strategy_name(strat))),
            });
        }

        run_compat_strategy_wave(
            ip,
            port,
            host,
            compat,
            check_body,
            &WAVE2_STRATEGIES,
            tls_profile,
            protector,
        )
        .await
        .map(|(strat, rtt)| NodeServiceCheck {
            service: service.to_string(),
            host: host.to_string(),
            ok: true,
            rtt_ms: Some(rtt),
            strategy: Some(strategy_name(strat).to_string()),
            detail: Some(format!("Bypassed with {}", strategy_name(strat))),
        })
    } else {
        let explicit_strat = resolve_strategy(effective_mode, None);
        let explicit_err = match test_single_compat_service_attempt(
            CompatServiceProbeTarget {
                ip,
                port,
                host: host.to_string(),
                compat: compat.clone(),
                strategy: Some(explicit_strat),
                check_body,
                check_ws: false,
            },
            tls_profile,
            protector.as_ref(),
        )
        .await
        {
            Ok(rtt) => {
                return Ok(NodeServiceCheck {
                    service: service.to_string(),
                    host: host.to_string(),
                    ok: true,
                    rtt_ms: Some(rtt),
                    strategy: Some(strategy_name(explicit_strat).to_string()),
                    detail: Some(format!("Bypassed with {}", strategy_name(explicit_strat))),
                });
            }
            Err(e) => e,
        };
        if let Ok(rtt) = test_single_compat_service_attempt(
            CompatServiceProbeTarget {
                ip,
                port,
                host: host.to_string(),
                compat: compat.clone(),
                strategy: None,
                check_body,
                check_ws: false,
            },
            tls_profile,
            protector.as_ref(),
        )
        .await
        {
            return Ok(NodeServiceCheck {
                service: service.to_string(),
                host: host.to_string(),
                ok: true,
                rtt_ms: Some(rtt),
                strategy: Some("direct".to_string()),
                detail: Some("Direct TLS fallback OK".to_string()),
            });
        }
        Err(explicit_err)
    }
}

async fn probe_node_async(
    node: &NodeConfig,
    secrets: &SecretBundle,
    protector: SharedProtector,
) -> ProbeNodeResponse {
    let timeout = Duration::from_secs(4);
    let started = Instant::now();
    let probe_target_v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443);

    match &node.kind {
        NodeKind::Direct => {
            const FOREIGN_PROBES: [SocketAddr; 4] = [
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)), 443),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 443),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(194, 242, 2, 2)), 443),
            ];
            let mut set = tokio::task::JoinSet::new();
            for addr in FOREIGN_PROBES {
                let prot_c = Arc::clone(&protector);
                set.spawn(async move {
                    connect_tcp_protected(addr, timeout, prot_c.as_ref(), true).await
                });
            }
            let mut any_ok = false;
            let mut last_err: Option<TransportError> = None;
            while let Some(joined) = set.join_next().await {
                if let Ok(res) = joined {
                    match res {
                        Ok(_) => {
                            any_ok = true;
                            set.abort_all();
                            break;
                        }
                        Err(e) => last_err = Some(e),
                    }
                }
            }
            if any_ok {
                ProbeNodeResponse {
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
                    service_checks: Vec::new(),
                }
            } else {
                let domestic_addr =
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(77, 88, 55, 242)), 443);
                if connect_tcp_protected(
                    domestic_addr,
                    Duration::from_secs(2),
                    protector.as_ref(),
                    true,
                )
                .await
                .is_ok()
                {
                    ProbeNodeResponse::err(
                        false,
                        Some(FailureClass::Network),
                        "carrier_foreign_ip_restricted".to_string(),
                    )
                } else if let Some(e) = last_err {
                    ProbeNodeResponse::err(false, Some(e.failure_class()), e.to_string())
                } else {
                    ProbeNodeResponse::err(
                        false,
                        Some(FailureClass::Network),
                        "Direct egress timed out".to_string(),
                    )
                }
            }
        }
        NodeKind::LocalCompat(compat) => {
            let targets: Vec<(&'static str, &'static str, bool, bool)> =
                if node.id.contains("video") {
                    vec![
                        ("YouTube", "www.youtube.com", true, false),
                        ("YouTube App API", "youtubei.googleapis.com", false, false),
                        ("YouTube CDN", "redirector.googlevideo.com", false, false),
                    ]
                } else if node.id.contains("messengers") {
                    vec![
                        ("Telegram", "kws2.web.telegram.org", false, true),
                        ("WhatsApp", "www.whatsapp.com", true, false),
                        ("WhatsApp Media", "mmg.whatsapp.net", false, false),
                    ]
                } else if node.id.contains("discord") {
                    vec![
                        ("Discord", "discord.com", false, false),
                        ("Discord GW", "gateway.discord.gg", false, false),
                    ]
                } else {
                    vec![
                        ("YouTube", "www.youtube.com", true, false),
                        ("Telegram", "kws2.web.telegram.org", false, true),
                        ("Discord", "discord.com", false, false),
                    ]
                };

            let target_count = targets.len();
            let mut set = tokio::task::JoinSet::new();
            for (idx, (svc, host, body, ws)) in targets.into_iter().enumerate() {
                let compat_c = compat.clone();
                let prot_c = Arc::clone(&protector);
                set.spawn(async move {
                    let check = probe_compat_service(svc, host, body, ws, &compat_c, prot_c).await;
                    (idx, check)
                });
            }
            let mut ordered: Vec<Option<NodeServiceCheck>> = vec![None; target_count];
            while let Some(joined) = set.join_next().await {
                if let Ok((idx, check)) = joined {
                    if idx < ordered.len() {
                        ordered[idx] = Some(check);
                    }
                }
            }
            let service_checks: Vec<NodeServiceCheck> = ordered.into_iter().flatten().collect();
            let ok_count = service_checks.iter().filter(|c| c.ok).count();
            let total = service_checks.len();
            let avg_rtt = {
                let sum: u32 = service_checks.iter().filter_map(|c| c.rtt_ms).sum();
                if ok_count > 0 {
                    Some(sum / (ok_count as u32))
                } else {
                    None
                }
            };
            let error = if ok_count == 0 {
                Some("all_services_blocked".to_string())
            } else if ok_count < total {
                Some(format!("partial: {ok_count}/{total}"))
            } else {
                None
            };

            ProbeNodeResponse {
                ok: ok_count > 0,
                rtt_ms: avg_rtt.or_else(|| Some(started.elapsed().as_millis() as u32)),
                tcp: ok_count > 0,
                udp: !compat.block_quic_443 || compat.udp_voice_compat,
                ipv4: true,
                ipv6: !compat.prefer_ipv4,
                encrypted: false,
                remote_dns: false,
                failure_class: (ok_count == 0).then_some(FailureClass::Network),
                error,
                service_checks,
            }
        }
        NodeKind::WireGuard(wg) => {
            let peer_sa = match resolve_probe_addr(&wg.endpoint_host, wg.endpoint_port, true).await
            {
                Ok(sa) => sa,
                Err(msg) => {
                    return ProbeNodeResponse::err(true, Some(FailureClass::NodeUnavailable), msg)
                }
            };
            let tun = match WireGuardTunnel::new(wg, secrets, peer_sa, protector.as_ref()) {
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
                            service_checks: Vec::new(),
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
            let pw = match s5.password_ref.as_deref() {
                Some(r) => match secrets.get(r) {
                    Some(v) => v.expose(),
                    None => {
                        return ProbeNodeResponse::err(
                            false,
                            Some(FailureClass::Auth),
                            "Missing SOCKS5 password secret".to_string(),
                        );
                    }
                },
                None => "",
            };
            let auth = s5.username.as_deref().map(|u| ProxyAuth {
                username: u,
                password: pw,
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
            match socks5_connect(sa, &target, auth.clone(), timeout, protector.as_ref()).await {
                Ok(_) => {
                    let udp_ok = if s5.udp_associate {
                        match socks5_udp_associate(sa, auth, timeout, protector.as_ref()).await {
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
                        service_checks: Vec::new(),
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
            let pw = match hp.password_ref.as_deref() {
                Some(r) => match secrets.get(r) {
                    Some(v) => v.expose(),
                    None => {
                        return ProbeNodeResponse::err(
                            false,
                            Some(FailureClass::Auth),
                            "Missing HTTP proxy password secret".to_string(),
                        );
                    }
                },
                None => "",
            };
            let auth = hp.username.as_deref().map(|u| ProxyAuth {
                username: u,
                password: pw,
                allow_plaintext_auth: hp.allow_insecure_plaintext_auth,
            });
            match http_connect(
                sa,
                &ProxyTarget::SocketAddr(probe_target_v4),
                auth,
                timeout,
                protector.as_ref(),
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
                    service_checks: Vec::new(),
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
            let pw = match hsp.password_ref.as_deref() {
                Some(r) => match secrets.get(r) {
                    Some(v) => v.expose(),
                    None => {
                        return ProbeNodeResponse::err(
                            true,
                            Some(FailureClass::Auth),
                            "Missing HTTPS proxy password secret".to_string(),
                        );
                    }
                },
                None => "",
            };
            let auth = hsp.username.as_deref().map(|u| (u, pw));
            let target = ProxyTarget::SocketAddr(probe_target_v4);
            let tls = TlsClientProfile::default();
            let first =
                https_connect(sa, sni, &target, auth, &tls, timeout, protector.as_ref()).await;
            let final_res = match first {
                Ok(s) => Ok(s),
                Err(err)
                    if hsp.allow_classical_curves_fallback
                        && !matches!(err, TransportError::TlsCert(_) | TransportError::Auth(_)) =>
                {
                    let fallback_tls = TlsClientProfile {
                        classical_curves_only: true,
                        extra_roots_pem: Vec::new(),
                        ..TlsClientProfile::default()
                    };
                    https_connect(
                        sa,
                        sni,
                        &target,
                        auth,
                        &fallback_tls,
                        timeout,
                        protector.as_ref(),
                    )
                    .await
                }
                Err(err) => Err(err),
            };
            match final_res {
                Ok(_) => ProbeNodeResponse {
                    ok: true,
                    rtt_ms: Some(started.elapsed().as_millis() as u32),
                    tcp: true,
                    udp: hsp.connect_udp
                        && bootfi_transport::masque::connect_udp(
                            sa,
                            hsp,
                            probe_target_v4,
                            auth,
                            Vec::new(),
                            timeout,
                            protector.as_ref(),
                        )
                        .await
                        .is_ok(),
                    ipv4: true,
                    ipv6: hsp.allow_ipv6,
                    encrypted: true,
                    remote_dns: true,
                    failure_class: None,
                    error: None,
                    service_checks: Vec::new(),
                },
                Err(e) => ProbeNodeResponse::err(true, Some(e.failure_class()), e.to_string()),
            }
        }
        NodeKind::WssRelay(wr) => {
            let token = wr
                .auth_token_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose());
            let tls = TlsClientProfile::default();
            match probe_wss_relay(wr, token, &tls, timeout, protector.as_ref()).await {
                Ok(rtt_ms) => ProbeNodeResponse {
                    ok: true,
                    rtt_ms: Some(rtt_ms),
                    tcp: true,
                    udp: false,
                    ipv4: true,
                    ipv6: wr.allow_ipv6,
                    encrypted: true,
                    remote_dns: true,
                    failure_class: None,
                    error: None,
                    service_checks: Vec::new(),
                },
                Err(e) => ProbeNodeResponse::err(true, Some(e.failure_class()), e.to_string()),
            }
        }
        NodeKind::XhttpRelay(xr) => {
            let token = xr
                .auth_token_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose());
            let tls = TlsClientProfile::default();
            match probe_xhttp_relay(xr, token, &tls, timeout, Arc::clone(&protector)).await {
                Ok(rtt_ms) => ProbeNodeResponse {
                    ok: true,
                    rtt_ms: Some(rtt_ms),
                    tcp: true,
                    udp: false,
                    ipv4: true,
                    ipv6: xr.allow_ipv6,
                    encrypted: true,
                    remote_dns: true,
                    failure_class: None,
                    error: None,
                    service_checks: Vec::new(),
                },
                Err(e) => ProbeNodeResponse::err(true, Some(e.failure_class()), e.to_string()),
            }
        }
        NodeKind::XdriveRelay(xd) => {
            let token = xd
                .auth_token_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose());
            let s3_secret = xd
                .s3_secret_key_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose());
            let tls = TlsClientProfile::default();
            match probe_xdrive_relay_with_secrets(
                xd,
                token,
                s3_secret,
                &tls,
                timeout,
                Arc::clone(&protector),
            )
            .await
            {
                Ok(rtt_ms) => ProbeNodeResponse {
                    ok: true,
                    rtt_ms: Some(rtt_ms),
                    tcp: true,
                    udp: false,
                    ipv4: true,
                    ipv6: xd.allow_ipv6,
                    encrypted: true,
                    remote_dns: true,
                    failure_class: None,
                    error: None,
                    service_checks: Vec::new(),
                },
                Err(e) => ProbeNodeResponse::err(true, Some(e.failure_class()), e.to_string()),
            }
        }
        NodeKind::WasmTransport(wt) => {
            let token = wt
                .auth_token_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose());
            let tls = TlsClientProfile::default();
            match probe_wasm_transport(wt, token, &tls, timeout, protector.as_ref()).await {
                Ok(rtt_ms) => ProbeNodeResponse {
                    ok: true,
                    rtt_ms: Some(rtt_ms),
                    tcp: true,
                    udp: false,
                    ipv4: true,
                    ipv6: wt.allow_ipv6,
                    encrypted: true,
                    remote_dns: true,
                    failure_class: None,
                    error: None,
                    service_checks: Vec::new(),
                },
                Err(e) => ProbeNodeResponse::err(true, Some(e.failure_class()), e.to_string()),
            }
        }
        NodeKind::ProxyPool(pp) => {
            let token = pp
                .auth_token_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose());
            let vless_uuid = pp
                .vless_uuid_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose());
            match probe_proxy_pool_with_secrets(pp, token, vless_uuid, timeout, protector.as_ref())
                .await
            {
                Ok(rtt_ms) => ProbeNodeResponse {
                    ok: true,
                    rtt_ms: Some(rtt_ms),
                    tcp: true,
                    udp: false,
                    ipv4: true,
                    ipv6: pp.allow_ipv6,
                    encrypted: !matches!(pp.pool_kind, bootfi_model::ProxyPoolKind::HttpProxyList),
                    remote_dns: true,
                    failure_class: None,
                    error: None,
                    service_checks: Vec::new(),
                },
                Err(e) => ProbeNodeResponse::err(true, Some(e.failure_class()), e.to_string()),
            }
        }
        NodeKind::DnsTunnel(dt) => {
            let tls = TlsClientProfile::default();
            match probe_dns_tunnel(dt, &tls, timeout, Arc::clone(&protector)).await {
                Ok(rtt_ms) => ProbeNodeResponse {
                    ok: true,
                    rtt_ms: Some(rtt_ms),
                    tcp: true,
                    udp: false,
                    ipv4: true,
                    ipv6: dt.allow_ipv6,
                    encrypted: true,
                    remote_dns: true,
                    failure_class: None,
                    error: None,
                    service_checks: Vec::new(),
                },
                Err(e) => ProbeNodeResponse::err(true, Some(e.failure_class()), e.to_string()),
            }
        }
        NodeKind::Hysteria2(h2) => {
            let encrypted = !h2.insecure
                || h2
                    .pin_sha256_hex
                    .as_deref()
                    .is_some_and(|p| !p.trim().is_empty());
            let Some(pw) = secrets.get(&h2.password_ref).map(|s| s.expose()) else {
                return ProbeNodeResponse::err(
                    encrypted,
                    Some(FailureClass::Auth),
                    "Missing Hysteria2 password secret".to_string(),
                );
            };
            let sal = h2
                .salamander_password_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|s| s.expose());
            let tls = TlsClientProfile::default();
            match bootfi_transport::probe_hysteria2(h2, pw, sal, &tls, timeout, protector.as_ref())
                .await
            {
                Ok(rtt_ms) => ProbeNodeResponse {
                    ok: true,
                    rtt_ms: Some(rtt_ms),
                    tcp: true,
                    udp: h2.udp_enabled,
                    ipv4: true,
                    ipv6: h2.allow_ipv6,
                    encrypted,
                    remote_dns: true,
                    failure_class: None,
                    error: None,
                    service_checks: Vec::new(),
                },
                Err(e) => ProbeNodeResponse::err(encrypted, Some(e.failure_class()), e.to_string()),
            }
        }
        NodeKind::Warp(w) => {
            let priv_key = w
                .private_key_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|s| s.expose());
            let tls = TlsClientProfile::default();
            match bootfi_transport::probe_warp_node(
                w,
                priv_key,
                &tls,
                timeout.min(Duration::from_millis(3000)),
                protector.as_ref(),
            )
            .await
            {
                Ok(rtt) => ProbeNodeResponse {
                    ok: true,
                    rtt_ms: Some(rtt),
                    tcp: w.mode == bootfi_model::WarpMode::WireGuardAwg,
                    udp: w.udp_enabled,
                    ipv4: w.local_ipv4.is_some() || w.mode == bootfi_model::WarpMode::MasqueH3,
                    ipv6: match w.mode {
                        bootfi_model::WarpMode::WireGuardAwg => w.local_ipv6.is_some(),
                        bootfi_model::WarpMode::MasqueH3 => w.allow_ipv6,
                    },
                    encrypted: true,
                    remote_dns: true,
                    failure_class: None,
                    error: None,
                    service_checks: Vec::new(),
                },
                Err(e) => ProbeNodeResponse::err(true, Some(e.failure_class()), e.to_string()),
            }
        }
        NodeKind::TrustTunnel(tt) => {
            let pw = tt
                .password_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|s| s.expose());
            let tls = TlsClientProfile::default();
            match bootfi_transport::probe_trusttunnel(tt, pw, &tls, timeout, protector.as_ref())
                .await
            {
                Ok(rtt_ms) => ProbeNodeResponse {
                    ok: true,
                    rtt_ms: Some(rtt_ms),
                    tcp: true,
                    udp: tt.udp_enabled,
                    ipv4: true,
                    ipv6: tt.allow_ipv6,
                    encrypted: true,
                    remote_dns: true,
                    failure_class: None,
                    error: None,
                    service_checks: Vec::new(),
                },
                Err(e) => ProbeNodeResponse::err(true, Some(e.failure_class()), e.to_string()),
            }
        }
        NodeKind::AnyTls(at) => {
            let Some(pw) = secrets.get(&at.password_ref).map(|s| s.expose()) else {
                return ProbeNodeResponse::err(
                    true,
                    Some(FailureClass::Auth),
                    "Missing AnyTLS password secret".to_string(),
                );
            };
            let tls = TlsClientProfile::default();
            match bootfi_transport::probe_anytls(at, pw, &tls, timeout, protector.as_ref()).await {
                Ok(rtt_ms) => ProbeNodeResponse {
                    ok: true,
                    rtt_ms: Some(rtt_ms),
                    tcp: true,
                    udp: at.udp_enabled,
                    ipv4: true,
                    ipv6: at.allow_ipv6,
                    encrypted: true,
                    remote_dns: true,
                    failure_class: None,
                    error: None,
                    service_checks: Vec::new(),
                },
                Err(e) => ProbeNodeResponse::err(true, Some(e.failure_class()), e.to_string()),
            }
        }
        NodeKind::TurnRelay(tr) => {
            let enc = matches!(tr.transport, bootfi_model::TurnTransport::Tls);
            let Some(pw) = secrets.get(&tr.password_ref).map(|s| s.expose()) else {
                return ProbeNodeResponse::err(
                    enc,
                    Some(FailureClass::Auth),
                    "Missing TURN password secret".to_string(),
                );
            };
            let tls = TlsClientProfile::default();
            match bootfi_transport::probe_turn_relay(tr, pw, &tls, timeout, protector.as_ref())
                .await
            {
                Ok(rtt_ms) => ProbeNodeResponse {
                    ok: true,
                    rtt_ms: Some(rtt_ms),
                    tcp: false,
                    udp: true,
                    ipv4: true,
                    ipv6: tr.allow_ipv6,
                    encrypted: enc,
                    remote_dns: false,
                    failure_class: None,
                    error: None,
                    service_checks: Vec::new(),
                },
                Err(e) => ProbeNodeResponse::err(enc, Some(e.failure_class()), e.to_string()),
            }
        }
        NodeKind::WebRtcSfu(sfu) => {
            let tok = sfu
                .auth_token_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|s| s.expose());
            let tls = TlsClientProfile::default();
            let enc = sfu
                .peer_pubkey_hex
                .as_deref()
                .map(str::trim)
                .is_some_and(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()));
            match bootfi_transport::probe_webrtc_sfu(sfu, tok, &tls, timeout, protector.as_ref())
                .await
            {
                Ok(rtt_ms) => ProbeNodeResponse {
                    ok: true,
                    rtt_ms: Some(rtt_ms),
                    tcp: true,
                    udp: false,
                    ipv4: true,
                    ipv6: sfu.allow_ipv6,
                    encrypted: enc,
                    remote_dns: true,
                    failure_class: None,
                    error: None,
                    service_checks: Vec::new(),
                },
                Err(e) => ProbeNodeResponse::err(enc, Some(e.failure_class()), e.to_string()),
            }
        }
        NodeKind::Vless(v) => {
            let encrypted = v.tls
                || v.reality_public_key_b64
                    .as_deref()
                    .is_some_and(|k| !k.trim().is_empty());
            let Some(uuid_str) = secrets.get(&v.uuid_ref).map(|s| s.expose()) else {
                return ProbeNodeResponse::err(
                    encrypted,
                    Some(FailureClass::Auth),
                    "Missing VLESS UUID secret".to_string(),
                );
            };
            let tls = TlsClientProfile::default();
            match bootfi_transport::probe_vless(v, uuid_str, &tls, timeout, Arc::clone(&protector))
                .await
            {
                Ok(rtt_ms) => ProbeNodeResponse {
                    ok: true,
                    rtt_ms: Some(rtt_ms),
                    tcp: true,
                    udp: v.udp_enabled,
                    ipv4: true,
                    ipv6: v.allow_ipv6,
                    encrypted,
                    remote_dns: true,
                    failure_class: None,
                    error: None,
                    service_checks: Vec::new(),
                },
                Err(e) => ProbeNodeResponse::err(encrypted, Some(e.failure_class()), e.to_string()),
            }
        }
    }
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
        let Ok(payload_str) = read_jstring(&mut env, &payload_utf8) else {
            return false;
        };
        let Ok(sig_str) = read_jstring(&mut env, &signature_hex) else {
            return false;
        };
        let Ok(pk_str) = read_jstring(&mut env, &pubkey_hex) else {
            return false;
        };
        bootfi_transport::verify_ed25519_bootstrap(payload_str.as_bytes(), &sig_str, &pk_str)
    }))
    .unwrap_or(false);
    u8::from(ok)
}
