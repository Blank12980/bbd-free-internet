//! JNI boundary between Android Kotlin service (`org.bootfi.android.nativebridge.NativeEngine`)
//! and the Rust BootFI core. Every entry point is panic-shielded and multi-session safe.

use bootfi_engine::{BootfiSession, BootfiSessionConfig, EventSink, OwnerResolver, TunHandle};
use bootfi_model::{
    strip_own_package_from_allow_list, validate_profile, NetworkState, PreviewRouteRequest,
    PreviewRouteResponse, PreviewScopeStatus, PreviewSource, ProfileConfig, SecretBundle,
    SessionId, SUPPORTED_PREVIEW_SCHEMA_VERSION,
};
use bootfi_transport::SharedProtector;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::oneshot;

use crate::callbacks::*;
use crate::runtime::*;

pub(super) fn handle_preview_route(session_id: i64, req_str: &str) -> String {
    let result = (|| -> Result<String, String> {
        let req: PreviewRouteRequest =
            serde_json::from_str(req_str).map_err(|e| format!("invalid preview request: {e}"))?;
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
    })();
    match result {
        Ok(s) => s,
        Err(msg) => {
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
    }
}

pub(super) fn handle_validate_config(cfg_str: &str, pkg_str: &str) -> String {
    let result = (|| -> Result<String, String> {
        let profile: ProfileConfig =
            serde_json::from_str(cfg_str).map_err(|e| format!("Invalid profile JSON: {e}"))?;
        let report = validate_profile(&profile, pkg_str);
        serde_json::to_string(&report).map_err(|e| format!("Serialization error: {e}"))
    })();
    match result {
        Ok(s) => s,
        Err(msg) => format!(
            "{{\"valid\":false,\"errors\":[{{\"path\":\"config\",\"code\":\"invalid_address\",\"message\":{}}}]}}",
            serde_json::to_string(&msg).unwrap_or_else(|_| "\"validation error\"".to_string())
        ),
    }
}

pub(super) struct StartSessionParams<'a> {
    pub(super) cfg_str: &'a str,
    pub(super) sec_str: &'a str,
    pub(super) plug_str: Option<&'a str>,
    pub(super) pkg_str: &'a str,
    pub(super) ready_timeout: Duration,
}

pub(super) fn handle_start_session(
    params: StartSessionParams<'_>,
    build_bridge: impl FnOnce() -> Result<
        (SharedProtector, Arc<dyn OwnerResolver>, Arc<dyn EventSink>),
        String,
    >,
    make_tun: impl FnOnce() -> Result<TunHandle, String>,
) -> Result<SessionId, String> {
    let raw_profile: ProfileConfig =
        serde_json::from_str(params.cfg_str).map_err(|e| format!("Invalid profile JSON: {e}"))?;
    let profile = strip_own_package_from_allow_list(&raw_profile, params.pkg_str);
    let secrets: SecretBundle;
    let plugin_registry: Arc<bootfi_plugin_host::PluginRegistry>;
    let protector: SharedProtector;
    let owner: Arc<dyn OwnerResolver>;
    let sink: Arc<dyn EventSink>;

    if let Some(plug_str) = params.plug_str {
        secrets = serde_json::from_str(params.sec_str)
            .map_err(|e| format!("Invalid secrets JSON: {e}"))?;
        let plugin_spec: Option<bootfi_plugin_api::PluginRuntimeSpec> = if plug_str
            .trim()
            .is_empty()
        {
            None
        } else {
            Some(serde_json::from_str(plug_str).map_err(|e| format!("Invalid plugins JSON: {e}"))?)
        };
        let (p, o, s) = build_bridge()?;
        protector = p;
        owner = o;
        sink = s;
        plugin_registry = Arc::new(bootfi_plugin_host::PluginRegistry::new());
        if let Some(ref spec) = plugin_spec {
            let net_bridge = Arc::new(bootfi_transport::TransportPluginNetBridge::new(
                Arc::clone(&protector),
                Vec::new(),
            ));
            let summary = plugin_registry.load_from_runtime_spec(spec, net_bridge);
            for (pid, err) in &summary.rejected {
                tracing::warn!(plugin_id = %pid, error = %err, "rejected plugin bundle on session start");
            }
        }
        let report =
            bootfi_model::validate_profile_with_plugin_trust(&profile, params.pkg_str, |pid| {
                plugin_registry.is_trusted_signed(pid)
            });
        if !report.valid {
            let msg = report
                .errors
                .first()
                .map(|e| e.message.clone())
                .unwrap_or_else(|| "Profile validation failed".to_string());
            return Err(msg);
        }
    } else {
        let report = validate_profile(&profile, params.pkg_str);
        if !report.valid {
            let msg = report
                .errors
                .first()
                .map(|e| e.message.clone())
                .unwrap_or_else(|| "Profile validation failed".to_string());
            return Err(msg);
        }
        secrets = serde_json::from_str(params.sec_str)
            .map_err(|e| format!("Invalid secrets JSON: {e}"))?;
        let (p, o, s) = build_bridge()?;
        protector = p;
        owner = o;
        sink = s;
        plugin_registry = Arc::new(bootfi_plugin_host::PluginRegistry::new());
    }

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| format!("Tokio runtime error: {e}"))?;
    let tun = make_tun()?;
    let session_id = NEXT_SESSION_ID.fetch_add(1, Ordering::SeqCst);
    let session_cfg = BootfiSessionConfig {
        session_id,
        own_package_name: params.pkg_str.to_string(),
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
        plugin_registry,
        plugin_runtime_spec: None,
    };

    let (ready_tx, ready_rx) = oneshot::channel();
    let ready_sink: Arc<dyn EventSink> = Arc::new(ReadyForwardSink {
        inner: sink,
        ready_tx: Mutex::new(Some(ready_tx)),
    });

    let handle = runtime.block_on(async {
        let h =
            BootfiSession::start_with_system_clock(session_cfg, tun, protector, owner, ready_sink);
        match tokio::time::timeout(params.ready_timeout, ready_rx).await {
            Ok(Ok(())) => Ok(h),
            _ => {
                h.stop(Duration::from_secs(1)).await;
                Err("engine startup timed out".to_string())
            }
        }
    })?;

    registry().lock().insert(
        session_id,
        Arc::new(RunningSession {
            runtime: BoundedRuntime::new(runtime),
            handle,
            last_snapshot: Mutex::new(None),
        }),
    );
    Ok(session_id)
}

pub(super) fn format_start_session_response(
    outcome: std::thread::Result<Result<SessionId, String>>,
) -> String {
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
    serde_json::to_string(&resp).unwrap_or_else(|_| "{\"ok\":false}".to_string())
}

pub(super) fn handle_update_policy(
    session_id: i64,
    cfg_str: &str,
    sec_str: &str,
    pkg_str: &str,
) -> UpdatePolicyResponse {
    let outcome = (|| -> Result<u64, String> {
        let raw_profile: ProfileConfig =
            serde_json::from_str(cfg_str).map_err(|e| format!("Invalid profile JSON: {e}"))?;
        let profile = strip_own_package_from_allow_list(&raw_profile, pkg_str);
        let secrets: SecretBundle =
            serde_json::from_str(sec_str).map_err(|e| format!("Invalid secrets JSON: {e}"))?;
        let sess = lookup_session(session_id as u64)?;
        sess.runtime.block_on(async {
            tokio::time::timeout(
                Duration::from_secs(5),
                sess.handle.update_policy(profile, secrets),
            )
            .await
            .map_err(|_| "update_policy timed out".to_string())?
        })
    })();
    match outcome {
        Ok(ver) => UpdatePolicyResponse {
            ok: true,
            policy_version: Some(ver),
            error: None,
        },
        Err(err) => UpdatePolicyResponse {
            ok: false,
            policy_version: None,
            error: Some(err),
        },
    }
}

pub(super) fn handle_notify_network_change(session_id: i64, net_str: &str) -> bool {
    let Ok(net_state) = serde_json::from_str::<NetworkState>(net_str) else {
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
}

pub(super) fn handle_stop_session(session_id: i64) -> bool {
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
}

pub(super) fn handle_notify_power_state(
    session_id: i64,
    screen_off: bool,
    device_idle: bool,
    power_save_os: bool,
) -> bool {
    let Ok(sess) = lookup_session(session_id as u64) else {
        return false;
    };
    sess.runtime
        .block_on(async {
            tokio::time::timeout(
                Duration::from_secs(2),
                sess.handle
                    .notify_power_state(screen_off, device_idle, power_save_os),
            )
            .await
        })
        .is_ok_and(|r| r.is_ok())
}

pub(super) fn handle_get_status(session_id: i64) -> String {
    let sid = session_id as u64;
    let res = (|| -> Result<String, String> {
        let sess = lookup_session(sid)?;
        let snap = sess.runtime.block_on(async {
            tokio::time::timeout(Duration::from_secs(5), sess.handle.status())
                .await
                .map_err(|_| "status timed out".to_string())?
        })?;
        *sess.last_snapshot.lock() = Some(snap.clone());
        serde_json::to_string(&snap).map_err(|e| e.to_string())
    })();
    match res {
        Ok(json) => json,
        Err(err) => {
            if err.contains("command channel closed") || err.contains("dropped before status") {
                if let Some(dead) = registry().lock().remove(&sid) {
                    drop(dead);
                }
            }
            "{\"active\":false}".to_string()
        }
    }
}

pub(super) fn handle_export_diagnostics(session_id: i64) -> String {
    let res = (|| -> Result<String, String> {
        let sess = lookup_session(session_id as u64)?;
        let snap = sess.runtime.block_on(async {
            tokio::time::timeout(Duration::from_secs(5), sess.handle.status())
                .await
                .map_err(|_| "status timed out".to_string())?
        })?;
        serde_json::to_string_pretty(&snap).map_err(|e| e.to_string())
    })();
    res.unwrap_or_else(|_| "{\"active\":false,\"note\":\"no active session\"}".to_string())
}

pub(super) fn handle_export_pcap(session_id: i64) -> Option<Vec<u8>> {
    let sess = lookup_session(session_id as u64).ok()?;
    sess.runtime
        .block_on(async {
            tokio::time::timeout(Duration::from_secs(5), sess.handle.export_pcap())
                .await
                .ok()?
                .ok()
        })
        .flatten()
}

pub(super) fn handle_set_site_tracking(session_id: i64, enabled: bool) -> bool {
    let Ok(sess) = lookup_session(session_id as u64) else {
        return false;
    };
    sess.runtime
        .block_on(async {
            tokio::time::timeout(
                Duration::from_secs(2),
                sess.handle.set_site_tracking_enabled(enabled),
            )
            .await
        })
        .is_ok_and(|r| r.is_ok())
}

pub(super) fn handle_drain_site_visits(session_id: i64) -> String {
    let Ok(sess) = lookup_session(session_id as u64) else {
        return "[]".to_string();
    };
    let recs = sess.runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(2), sess.handle.drain_site_visits())
            .await
            .ok()
            .and_then(|r| r.ok())
    });
    match recs {
        Some(list) => serde_json::to_string(&list).unwrap_or_else(|_| "[]".to_string()),
        None => "[]".to_string(),
    }
}
