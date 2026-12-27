//! JNI boundary between Android Kotlin service (`org.bootfi.android.nativebridge.NativeEngine`)
//! and the Rust BootFI core. Every entry point is panic-shielded and multi-session safe.

use bootfi_model::{
    AvailabilityDiagMode, AvailabilityDiagReport, AvailabilityDiagRequest, AvailabilityDiagSummary,
    NodeConfig, SecretBundle,
};
use bootfi_transport::{
    run_availability_diagnostics_with_progress, run_availability_diagnostics_with_secrets,
    DiagProgressSink, SharedProtector,
};
use jni::objects::{JObject, JString};
use jni::JNIEnv;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::callbacks::*;
use crate::node_probe::probe_node_async_with_plugins;
use crate::plugin_handlers::load_plugin_registry_from_json;
use crate::runtime::*;

pub(super) fn handle_probe_node_with_plugins(
    node_str: &str,
    sec_str: &str,
    plug_str: Option<&str>,
    build_protector: impl FnOnce() -> Result<SharedProtector, String>,
) -> ProbeNodeResponse {
    let Ok(node) = serde_json::from_str::<NodeConfig>(node_str) else {
        return ProbeNodeResponse::err(false, None, "Malformed node configuration");
    };
    let Ok(secrets) = serde_json::from_str::<SecretBundle>(sec_str) else {
        return ProbeNodeResponse::err(false, None, "Malformed secrets bundle");
    };
    let protector = match build_protector() {
        Ok(p) => p,
        Err(msg) => return ProbeNodeResponse::err(false, None, msg),
    };
    let reg_opt = match plug_str.filter(|s| !s.trim().is_empty()) {
        None => None,
        Some(pstr) => match load_plugin_registry_from_json(pstr, Arc::clone(&protector)) {
            Ok((reg, _, _)) => Some(reg),
            Err(msg) => return ProbeNodeResponse::err(false, None, msg),
        },
    };
    let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return ProbeNodeResponse::err(false, None, "Probe runtime init failed");
    };
    let out = rt.block_on(async move {
        probe_node_async_with_plugins(&node, &secrets, protector, reg_opt).await
    });
    rt.shutdown_timeout(Duration::from_millis(250));
    out
}

pub(super) fn diag_error_report(
    mode: AvailabilityDiagMode,
    msg: impl Into<String>,
) -> AvailabilityDiagReport {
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

pub(super) fn execute_diagnostics_jni<'local>(
    env: JNIEnv<'local>,
    request_json: JString<'local>,
    secrets_json: Option<JString<'local>>,
    callbacks: JObject<'local>,
) -> JString<'local> {
    execute_diagnostics_with_plugins_jni(env, request_json, secrets_json, None, callbacks)
}

pub(super) fn handle_run_diagnostics_with_plugins(
    req_str: &str,
    sec_str: Option<&str>,
    plug_str: Option<&str>,
    protector: SharedProtector,
    sink: Option<DiagProgressSink>,
    cancel_flag: Arc<AtomicBool>,
) -> AvailabilityDiagReport {
    let Ok(req) = serde_json::from_str::<AvailabilityDiagRequest>(req_str) else {
        return diag_error_report(
            AvailabilityDiagMode::Quick,
            "Malformed availability diagnostics request",
        );
    };
    let secrets = match sec_str {
        Some(s) => match serde_json::from_str::<SecretBundle>(s) {
            Ok(bundle) => bundle,
            Err(_) => return diag_error_report(req.mode, "Malformed secrets bundle"),
        },
        None => SecretBundle::default(),
    };
    let plugins_str_opt = plug_str.filter(|s| !s.trim().is_empty());
    let mode = req.mode;
    let Ok(rt) = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    else {
        return diag_error_report(mode, "Diagnostics runtime init failed");
    };
    let flag_for_run = Arc::clone(&cancel_flag);
    let report = rt.block_on(async move {
        let rep = if secrets.secrets.is_empty() {
            run_availability_diagnostics_with_progress(
                &req,
                Arc::clone(&protector),
                sink,
                flag_for_run,
            )
            .await
        } else {
            run_availability_diagnostics_with_secrets(
                &req,
                &secrets,
                Arc::clone(&protector),
                sink,
                flag_for_run,
            )
            .await
        };
        if let Some(pstr) = plugins_str_opt {
            if let Ok((reg, spec, rejected)) =
                load_plugin_registry_from_json(pstr, Arc::clone(&protector))
            {
                if !rejected.is_empty() {
                    tracing::warn!(
                        count = rejected.len(),
                        "some plugins rejected during diagnostics"
                    );
                }
                let failed_services_set: std::collections::BTreeSet<String> = rep
                    .targets
                    .iter()
                    .filter(|t| {
                        !matches!(
                            t.status,
                            bootfi_model::ServiceCheckStatus::OkDirect
                                | bootfi_model::ServiceCheckStatus::OkWithDesync
                                | bootfi_model::ServiceCheckStatus::OkViaSmartDns
                                | bootfi_model::ServiceCheckStatus::OkViaProxy
                                | bootfi_model::ServiceCheckStatus::OkViaRelay
                        )
                    })
                    .map(|t| t.category.clone())
                    .collect();
                let failed_services: Vec<String> = failed_services_set.into_iter().collect();
                for bundle in &spec.bundles {
                    let Some(plugin) = reg.get(&bundle.manifest.id) else {
                        continue;
                    };
                    if plugin
                        .manifest()
                        .has_hook(bootfi_plugin_api::PluginHookKind::DiagnosticProbe)
                    {
                        if let Ok(diag_resp) =
                            plugin.run_diagnostic(&bootfi_plugin_api::PluginDiagRequest {
                                targets: rep.targets.iter().map(|t| t.host.clone()).collect(),
                                mode: format!("{:?}", req.mode).to_ascii_lowercase(),
                                network_transport: None,
                                config_json: String::new(),
                            })
                        {
                            tracing::info!(
                                plugin_id = %bundle.manifest.id,
                                checks = diag_resp.checks.len(),
                                "executed DiagnosticProbe plugin without mutating rep.targets"
                            );
                        }
                    }
                    if plugin
                        .manifest()
                        .has_hook(bootfi_plugin_api::PluginHookKind::AutoTuneAdvisor)
                    {
                        if let Ok(advice) =
                            plugin.advise_autotune(&bootfi_plugin_api::PluginAutoTuneRequest {
                                network_transport: None,
                                failed_services: failed_services.clone(),
                                observed_strategies: std::collections::BTreeMap::new(),
                                penalized_strategies: req.penalized_strategies.clone(),
                                config_json: String::new(),
                            })
                        {
                            let valid_ir_count = advice
                                .recommended_strategies
                                .values()
                                .filter(|ir_hex| {
                                    bootfi_model::StrategyIr::from_canonical_str(ir_hex.trim())
                                        .is_ok_and(|ir| {
                                            bootfi_model::validate_strategy_ir(
                                                &ir,
                                                bootfi_model::RuntimeCaps::ANDROID_NON_ROOT,
                                                bootfi_model::IrProtocolContext::Tls,
                                            )
                                            .is_ok()
                                        })
                                })
                                .count();
                            tracing::info!(
                                plugin_id = %bundle.manifest.id,
                                valid_ir_count,
                                reason = ?advice.reason,
                                "evaluated AutoTuneAdvisor plugin without polluting rep.targets"
                            );
                        }
                    }
                }
            }
        }
        rep
    });
    rt.shutdown_timeout(Duration::from_millis(250));
    report
}

pub(super) fn execute_diagnostics_with_plugins_jni<'local>(
    mut env: JNIEnv<'local>,
    request_json: JString<'local>,
    secrets_json: Option<JString<'local>>,
    plugins_json: Option<JString<'local>>,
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
        let sec_str = match secrets_json {
            Some(sj) => match read_secret_jstring(&mut env, &sj) {
                Ok(s) => Some(s),
                Err(_) => {
                    return diag_error_report(
                        AvailabilityDiagMode::Quick,
                        "Invalid secrets JSON string",
                    )
                }
            },
            None => None,
        };
        let plugins_str_opt = plugins_json
            .and_then(|pj| read_jstring(&mut env, &pj).ok())
            .filter(|s| !s.trim().is_empty());
        let Ok(jvm) = env.get_java_vm() else {
            clear_jni_exception(&mut env);
            return diag_error_report(AvailabilityDiagMode::Quick, "Missing JavaVM");
        };
        let Ok(callback_ref) = env.new_global_ref(callbacks) else {
            clear_jni_exception(&mut env);
            return diag_error_report(AvailabilityDiagMode::Quick, "Failed to retain callback ref");
        };
        let bridge = Arc::new(JniCallbacksBridge { jvm, callback_ref });
        let protector: SharedProtector = bridge.clone();
        let progress_bridge = Arc::clone(&bridge);
        let sink: DiagProgressSink = Arc::new(move |ev| {
            if let Ok(json) = serde_json::to_string(&ev) {
                progress_bridge.emit_raw_event_json(&json);
            }
        });
        handle_run_diagnostics_with_plugins(
            &req_str,
            sec_str.as_ref().map(|s| s.as_str()),
            plugins_str_opt.as_deref(),
            protector,
            Some(sink),
            Arc::clone(&cancel_flag),
        )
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
