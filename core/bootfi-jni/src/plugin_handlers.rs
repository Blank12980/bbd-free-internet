//! JNI boundary between Android Kotlin service (`org.bootfi.android.nativebridge.NativeEngine`)
//! and the Rust BootFI core. Every entry point is panic-shielded and multi-session safe.

use bootfi_model::{strip_own_package_from_allow_list, ProfileConfig, SecretBundle};
use bootfi_transport::SharedProtector;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use crate::runtime::*;

pub(super) fn handle_validate_config_with_trusted_plugins(
    cfg_str: &str,
    pkg_str: &str,
    trusted_str: &str,
) -> String {
    let result = (|| -> Result<String, String> {
        let profile: ProfileConfig =
            serde_json::from_str(cfg_str).map_err(|e| format!("Invalid profile JSON: {e}"))?;
        let trusted_ids: std::collections::HashSet<String> = if trusted_str.trim().is_empty() {
            std::collections::HashSet::new()
        } else {
            serde_json::from_str(trusted_str)
                .map_err(|e| format!("Invalid trusted_plugin_ids JSON: {e}"))?
        };
        let report = bootfi_model::validate_profile_with_plugin_trust(&profile, pkg_str, |pid| {
            trusted_ids.contains(pid)
        });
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

pub(super) fn handle_verify_signed_bootstrap_v2(
    domain_str: &str,
    payload_str: &str,
    sig_str: &str,
    pk_str: &str,
    now_ms: i64,
    last_seq: i64,
) -> i64 {
    if now_ms < 0 || last_seq < 0 {
        return -1;
    }
    match bootfi_transport::verify_ed25519_bootstrap_v2(
        domain_str,
        payload_str.as_bytes(),
        sig_str,
        pk_str,
        now_ms as u64,
        last_seq as u64,
    ) {
        Some(seq) => i64::try_from(seq).unwrap_or(-1),
        None => -1,
    }
}

pub(super) struct DenyAllPluginNetBridge;

impl bootfi_plugin_host::PluginNetBridge for DenyAllPluginNetBridge {
    fn protect_fd(&self, _raw_fd: i32) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "network access disabled in subscription parser sandbox",
        ))
    }

    fn resolve_public_addrs(
        &self,
        _host: &str,
        _port: u16,
        _allow_ipv6: bool,
        _timeout: Duration,
    ) -> Result<Vec<SocketAddr>, bootfi_plugin_api::PluginError> {
        Err(bootfi_plugin_api::PluginError::CapabilityDenied(
            "DNS disabled in subscription parser sandbox".to_string(),
        ))
    }
}

pub(super) type LoadedPluginRegistry = (
    Arc<bootfi_plugin_host::PluginRegistry>,
    bootfi_plugin_api::PluginRuntimeSpec,
    Vec<(String, String)>,
);

pub(super) fn load_plugin_registry_from_json(
    plugins_json: &str,
    protector: SharedProtector,
) -> Result<LoadedPluginRegistry, String> {
    let spec: bootfi_plugin_api::PluginRuntimeSpec =
        serde_json::from_str(plugins_json).map_err(|e| format!("Invalid plugins JSON: {e}"))?;
    let reg = Arc::new(bootfi_plugin_host::PluginRegistry::new());
    let net_bridge = Arc::new(bootfi_transport::TransportPluginNetBridge::new(
        protector,
        Vec::new(),
    ));
    let summary = reg.load_from_runtime_spec(&spec, net_bridge);
    for (pid, err) in &summary.rejected {
        tracing::warn!(plugin_id = %pid, error = %err, "rejected plugin bundle during load");
    }
    Ok((reg, spec, summary.rejected))
}

pub(super) fn handle_update_policy_with_plugins(
    session_id: i64,
    cfg_str: &str,
    sec_str: &str,
    plug_str: &str,
    pkg_str: &str,
) -> UpdatePolicyResponse {
    let outcome = (|| -> Result<u64, String> {
        let raw_profile: ProfileConfig =
            serde_json::from_str(cfg_str).map_err(|e| format!("Invalid profile JSON: {e}"))?;
        let profile = strip_own_package_from_allow_list(&raw_profile, pkg_str);
        let secrets: SecretBundle =
            serde_json::from_str(sec_str).map_err(|e| format!("Invalid secrets JSON: {e}"))?;
        let plugin_spec: Option<bootfi_plugin_api::PluginRuntimeSpec> = if plug_str
            .trim()
            .is_empty()
        {
            None
        } else {
            Some(serde_json::from_str(plug_str).map_err(|e| format!("Invalid plugins JSON: {e}"))?)
        };
        let sess = lookup_session(session_id as u64)?;
        sess.runtime.block_on(async {
            tokio::time::timeout(
                Duration::from_secs(8),
                sess.handle
                    .update_policy_with_plugins(profile, secrets, plugin_spec),
            )
            .await
            .map_err(|_| "update_policy_with_plugins timed out".to_string())?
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

pub(super) fn handle_inspect_plugin_bundle(b_str: &str, t_str: &str) -> String {
    let bundle: bootfi_plugin_api::PluginBundle = match serde_json::from_str(b_str) {
        Ok(b) => b,
        Err(e) => {
            return serde_json::json!({
                "ok": false,
                "error": format!("Malformed .bfplug bundle: {e}"),
                "trust_status": { "status": "untrusted", "reason": "malformed bundle" }
            })
            .to_string();
        }
    };
    let trust: bootfi_plugin_api::PluginTrustPolicy = if t_str.trim().is_empty() {
        bootfi_plugin_api::PluginTrustPolicy::default()
    } else {
        match serde_json::from_str(t_str) {
            Ok(t) => t,
            Err(e) => {
                return serde_json::json!({
                    "ok": false,
                    "error": format!("Malformed trust policy: {e}"),
                    "trust_status": { "status": "untrusted", "reason": "malformed trust policy" }
                })
                .to_string();
            }
        }
    };
    let report = bootfi_plugin_host::inspect_plugin_bundle(&bundle, &trust);
    serde_json::to_string(&report).unwrap_or_else(|_| "{\"ok\":false}".to_string())
}

pub(super) fn handle_probe_plugin(
    id_str: &str,
    cfg_str: &str,
    sec_str: &str,
    plug_str: &str,
    protector: SharedProtector,
) -> String {
    let Ok(secrets) = serde_json::from_str::<SecretBundle>(sec_str) else {
        return serde_json::json!({ "ok": false, "error": "Malformed secrets bundle" }).to_string();
    };
    let (reg, _, _) = match load_plugin_registry_from_json(plug_str, protector) {
        Ok(pair) => pair,
        Err(e) => return serde_json::json!({ "ok": false, "error": e }).to_string(),
    };
    let Some(plugin) = reg.get(id_str) else {
        return serde_json::json!({
            "ok": false,
            "error": format!("Plugin '{id_str}' not loaded or untrusted")
        })
        .to_string();
    };
    let mut secret_map = std::collections::BTreeMap::new();
    for (k, v) in &secrets.secrets {
        secret_map.insert(
            k.clone(),
            bootfi_plugin_api::PluginSecretValue::new(v.expose()),
        );
    }
    let _ = plugin.init(&bootfi_plugin_api::PluginInitPayload {
        plugin_id: id_str.to_string(),
        config_json: cfg_str.to_string(),
        secrets: secret_map.clone(),
    });
    let probe_res = plugin.probe_transport(&bootfi_plugin_api::PluginProbeRequest {
        config_json: cfg_str.to_string(),
        secrets: secret_map,
        timeout_ms: 4000,
        allow_ipv6: false,
    });
    match probe_res {
        Ok(resp) => serde_json::to_string(&resp).unwrap_or_else(|_| "{\"ok\":false}".to_string()),
        Err(bootfi_plugin_api::PluginError::Unsupported(_)) => {
            match plugin.run_diagnostic(&bootfi_plugin_api::PluginDiagRequest {
                targets: Vec::new(),
                mode: "self_test".to_string(),
                network_transport: None,
                config_json: cfg_str.to_string(),
            }) {
                Ok(diag) => {
                    let all_ok = !diag.checks.is_empty() && diag.checks.iter().all(|c| c.ok);
                    serde_json::json!({
                        "ok": all_ok,
                        "detail": format!("{} diagnostic check(s)", diag.checks.len())
                    })
                    .to_string()
                }
                Err(e) => serde_json::json!({ "ok": false, "error": e.to_string() }).to_string(),
            }
        }
        Err(e) => serde_json::json!({ "ok": false, "error": e.to_string() }).to_string(),
    }
}

pub(super) fn handle_parse_subscription_with_plugins(
    raw_str: &str,
    src_str: Option<&str>,
    plug_str: &str,
) -> String {
    let spec: bootfi_plugin_api::PluginRuntimeSpec = match serde_json::from_str(plug_str) {
        Ok(s) => s,
        Err(e) => {
            return serde_json::json!({
                "uris": [],
                "nodes": [],
                "warnings": [format!("Invalid plugins JSON: {e}")]
            })
            .to_string();
        }
    };
    let reg = Arc::new(bootfi_plugin_host::PluginRegistry::new());
    let deny_bridge = Arc::new(DenyAllPluginNetBridge);
    let summary = reg.load_from_runtime_spec(&spec, deny_bridge);
    const MAX_TOTAL_SUB_ENTRIES: usize = 256;
    let mut combined = bootfi_plugin_api::PluginSubscriptionParseResponse::default();
    for (pid, err) in &summary.rejected {
        combined
            .warnings
            .push(format!("rejected plugin {pid}: {err}"));
    }
    for bundle in &spec.bundles {
        if combined.uris.len() + combined.nodes.len() >= MAX_TOTAL_SUB_ENTRIES {
            combined
                .warnings
                .push("subscription entry limit reached (256)".to_string());
            break;
        }
        if let Some(plugin) = reg.get(&bundle.manifest.id) {
            if plugin
                .manifest()
                .has_hook(bootfi_plugin_api::PluginHookKind::SubscriptionParser)
            {
                let rem = MAX_TOTAL_SUB_ENTRIES
                    .saturating_sub(combined.uris.len() + combined.nodes.len())
                    .clamp(1, 128) as u32;
                if let Ok(resp) =
                    plugin.parse_subscription(&bootfi_plugin_api::PluginSubscriptionParseRequest {
                        raw_content: raw_str.to_string(),
                        source_url: src_str.map(str::to_string),
                        max_entries: rem,
                        config_json: String::new(),
                    })
                {
                    let space_for_uris = MAX_TOTAL_SUB_ENTRIES
                        .saturating_sub(combined.uris.len() + combined.nodes.len());
                    combined
                        .uris
                        .extend(resp.uris.into_iter().take(space_for_uris));
                    let space_for_nodes = MAX_TOTAL_SUB_ENTRIES
                        .saturating_sub(combined.uris.len() + combined.nodes.len());
                    combined
                        .nodes
                        .extend(resp.nodes.into_iter().take(space_for_nodes));
                    combined.warnings.extend(resp.warnings);
                }
            }
        }
    }
    serde_json::to_string(&combined)
        .unwrap_or_else(|_| "{\"uris\":[],\"nodes\":[],\"warnings\":[]}".to_string())
}
