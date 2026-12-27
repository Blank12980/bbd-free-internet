use crate::crypto::verify_plugin_bundle;
use crate::net_bridge::PluginNetBridge;
use crate::sandbox::{CompiledWasmPlugin, WasmPluginRuntime};
use bootfi_model::{NodeKind, PluginAttachmentConfig, ProfileConfig, SecretBundle};
use bootfi_plugin_api::{
    BootfiPlugin, PacketAction, PacketMeta, PluginAutoTuneRequest, PluginAutoTuneResponse,
    PluginDiagRequest, PluginDiagResponse, PluginDnsFilterRequest, PluginDnsFilterResponse,
    PluginDnsResolveRequest, PluginDnsResolveResponse, PluginError, PluginEventNotice,
    PluginHookKind, PluginInitPayload, PluginPolicyRequest, PluginPolicyResponse,
    PluginRuntimeSpec, PluginSecretValue, PluginStrategyRequest, PluginStrategyResponse,
    PluginSubscriptionParseRequest, PluginSubscriptionParseResponse, PluginTrustStatus,
};
use parking_lot::RwLock;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use tokio::sync::mpsc;

/// Outcome summary produced when loading or hot-reloading plugins from a `PluginRuntimeSpec`.
#[derive(Debug, Default, Clone)]
pub struct PluginLoadSummary {
    pub loaded: Vec<(String, PluginTrustStatus)>,
    pub rejected: Vec<(String, String)>,
}

/// Plugin instance paired with its active profile attachment configuration and resolved secrets.
#[derive(Clone)]
pub struct BoundPlugin {
    pub plugin: Arc<dyn BootfiPlugin>,
    pub config_json: String,
    pub secret_refs: BTreeMap<String, String>,
    pub priority: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct AttachmentKey {
    plugin_id: String,
    config_json: String,
    secret_refs: BTreeMap<String, String>,
}

impl AttachmentKey {
    fn from_att(att: &PluginAttachmentConfig) -> Self {
        Self {
            plugin_id: att.plugin_id.clone(),
            config_json: att.config_json.clone(),
            secret_refs: att.secret_refs.clone(),
        }
    }
}

#[derive(Default)]
struct RegistryInner {
    native_plugins: HashMap<String, Arc<dyn BootfiPlugin>>,
    compiled_wasm: HashMap<String, Arc<CompiledWasmPlugin>>,
    wasm_plugins: HashMap<String, Arc<dyn BootfiPlugin>>,
    attachment_runtimes: HashMap<AttachmentKey, Arc<dyn BootfiPlugin>>,
    trust_statuses: HashMap<String, PluginTrustStatus>,
    enabled: bool,
}

/// Thread-safe unified registry hosting both compile-time native Rust plugins and dynamically
/// verified/sandboxed WASM plugins.
#[derive(Default)]
pub struct PluginRegistry {
    inner: RwLock<RegistryInner>,
}

impl std::fmt::Debug for PluginRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let inner = self.inner.read();
        f.debug_struct("PluginRegistry")
            .field("enabled", &inner.enabled)
            .field("native_count", &inner.native_plugins.len())
            .field("wasm_count", &inner.wasm_plugins.len())
            .finish()
    }
}

impl PluginRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a compile-time native Rust plugin (always preserved across WASM hot-reloads).
    pub fn register_native(&self, plugin: Arc<dyn BootfiPlugin>) {
        let id = plugin.manifest().id.clone();
        let mut inner = self.inner.write();
        inner.enabled = true;
        inner.native_plugins.insert(id, plugin);
    }

    /// Returns whether the plugin subsystem currently has any active plugins loaded.
    pub fn is_empty(&self) -> bool {
        let inner = self.inner.read();
        inner.native_plugins.is_empty() && inner.wasm_plugins.is_empty()
    }

    /// Returns a loaded plugin by ID (native takes priority for compile-time built-ins).
    pub fn get(&self, plugin_id: &str) -> Option<Arc<dyn BootfiPlugin>> {
        let inner = self.inner.read();
        if let Some(p) = inner.native_plugins.get(plugin_id) {
            return Some(Arc::clone(p));
        }
        if !inner.enabled {
            return None;
        }
        inner.wasm_plugins.get(plugin_id).map(Arc::clone)
    }

    pub fn trust_status(&self, plugin_id: &str) -> Option<PluginTrustStatus> {
        self.inner.read().trust_statuses.get(plugin_id).cloned()
    }

    /// Returns true strictly for compile-time native plugins or Ed25519-verified signed WASM
    /// plugins. Unsigned dev-pinned and untrusted plugins always return false.
    pub fn is_trusted_signed(&self, plugin_id: &str) -> bool {
        let inner = self.inner.read();
        if inner.native_plugins.contains_key(plugin_id) {
            return true;
        }
        if !inner.enabled {
            return false;
        }
        matches!(
            inner.trust_statuses.get(plugin_id),
            Some(PluginTrustStatus::VerifiedSigned { .. })
        )
    }

    /// Clears `is_encrypted_tunnel` on any `NodeKind::Plugin` whose backing plugin is not a
    /// verified signed or compile-time native plugin.
    pub fn enforce_plugin_tunnel_trust(&self, profile: &mut ProfileConfig) {
        for node in &mut profile.nodes {
            if let NodeKind::Plugin(ref mut pl) = node.kind {
                if pl.is_encrypted_tunnel && !self.is_trusted_signed(&pl.plugin_id) {
                    tracing::warn!(
                        node_id = %node.id,
                        plugin = %pl.plugin_id,
                        "clearing unverified is_encrypted_tunnel flag on plugin node"
                    );
                    pl.is_encrypted_tunnel = false;
                }
            }
        }
    }

    /// Verifies, compiles, and atomically swaps all dynamic WASM plugins described by `spec`.
    pub fn load_from_runtime_spec(
        &self,
        spec: &PluginRuntimeSpec,
        net_bridge: Arc<dyn PluginNetBridge>,
    ) -> PluginLoadSummary {
        let mut summary = PluginLoadSummary::default();
        if !spec.enabled {
            let mut inner = self.inner.write();
            inner.compiled_wasm.clear();
            inner.wasm_plugins.clear();
            inner.attachment_runtimes.clear();
            inner.trust_statuses.clear();
            inner.enabled = !inner.native_plugins.is_empty();
            return summary;
        }

        let mut next_compiled: HashMap<String, Arc<CompiledWasmPlugin>> = HashMap::new();
        let mut next_wasm: HashMap<String, Arc<dyn BootfiPlugin>> = HashMap::new();
        let mut next_trust: HashMap<String, PluginTrustStatus> = HashMap::new();
        for bundle in &spec.bundles {
            let id = bundle.manifest.id.clone();
            match verify_plugin_bundle(bundle, &spec.trust) {
                Ok(verified) => {
                    let trust = verified.trust_status.clone();
                    match CompiledWasmPlugin::compile(verified, Arc::clone(&net_bridge)) {
                        Ok(compiled) => {
                            let compiled_arc = Arc::new(compiled);
                            let runtime: Arc<dyn BootfiPlugin> =
                                Arc::new(WasmPluginRuntime::new(Arc::clone(&compiled_arc)));
                            summary.loaded.push((id.clone(), trust.clone()));
                            next_trust.insert(id.clone(), trust);
                            next_compiled.insert(id.clone(), compiled_arc);
                            next_wasm.insert(id, runtime);
                        }
                        Err(e) => {
                            tracing::warn!(plugin = %id, error = %e, "rejected WASM plugin on compile");
                            summary.rejected.push((id, e.to_string()));
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!(plugin = %id, error = %e, "rejected WASM plugin on verification");
                    summary.rejected.push((id, e.to_string()));
                }
            }
        }

        let mut inner = self.inner.write();
        inner.compiled_wasm = next_compiled;
        inner.wasm_plugins = next_wasm;
        inner.attachment_runtimes.clear();
        inner.trust_statuses = next_trust;
        inner.enabled = spec.enabled || !inner.native_plugins.is_empty();
        summary
    }

    /// Resolves secrets referenced by a plugin node/attachment from `SecretBundle`.
    pub fn resolve_secrets(
        secret_refs: &BTreeMap<String, String>,
        bundle: &SecretBundle,
    ) -> BTreeMap<String, PluginSecretValue> {
        let mut out = BTreeMap::new();
        for (slot, ref_key) in secret_refs {
            if let Some(val) = bundle.get(ref_key) {
                out.insert(slot.clone(), PluginSecretValue::new(val.expose()));
            }
        }
        out
    }

    /// Initializes all loaded plugins matching `attachments` using resolved Keystore secrets.
    /// Each distinct WASM attachment `(plugin_id, config_json, secret_refs)` receives an isolated
    /// `WasmPluginRuntime` sharing the compiled `wasmi::Module` so multiple attachments never
    /// clobber one another's configuration or secrets.
    pub fn init_attachments(&self, attachments: &[PluginAttachmentConfig], secrets: &SecretBundle) {
        let mut sorted: Vec<&PluginAttachmentConfig> =
            attachments.iter().filter(|a| a.enabled).collect();
        sorted.sort_by_key(|a| a.priority);

        let mut init_jobs: Vec<(String, Arc<dyn BootfiPlugin>, PluginInitPayload)> = Vec::new();
        let mut next_att_runtimes: HashMap<AttachmentKey, Arc<dyn BootfiPlugin>> = HashMap::new();
        let mut initialized_native: HashSet<String> = HashSet::new();

        {
            let inner = self.inner.read();
            for att in sorted {
                let key = AttachmentKey::from_att(att);
                if next_att_runtimes.contains_key(&key) {
                    continue;
                }
                let payload = PluginInitPayload {
                    plugin_id: att.plugin_id.clone(),
                    config_json: att.config_json.clone(),
                    secrets: Self::resolve_secrets(&att.secret_refs, secrets),
                };
                if let Some(native) = inner.native_plugins.get(&att.plugin_id) {
                    if initialized_native.insert(att.plugin_id.clone()) {
                        let p = Arc::clone(native);
                        next_att_runtimes.insert(key, Arc::clone(&p));
                        init_jobs.push((att.plugin_id.clone(), p, payload));
                    } else {
                        tracing::warn!(
                            plugin = %att.plugin_id,
                            "ignoring conflicting lower-priority attachment for native plugin; keeping highest-priority config"
                        );
                    }
                    continue;
                }
                if !inner.enabled {
                    continue;
                }
                if let Some(compiled) = inner.compiled_wasm.get(&att.plugin_id) {
                    let runtime: Arc<dyn BootfiPlugin> =
                        Arc::new(WasmPluginRuntime::new(Arc::clone(compiled)));
                    next_att_runtimes.insert(key, Arc::clone(&runtime));
                    init_jobs.push((att.plugin_id.clone(), runtime, payload));
                }
            }
        }

        for (plugin_id, plugin, payload) in init_jobs {
            if let Err(e) = plugin.init(&payload) {
                tracing::warn!(plugin = %plugin_id, error = %e, "plugin init failed");
            }
        }

        self.inner.write().attachment_runtimes = next_att_runtimes;
    }

    /// Returns enabled plugins matching `hook`, `domain`, and `node_id`, ordered by attachment priority.
    /// An empty `enabled_hooks` list enables **no** hooks (explicit least-privilege).
    pub fn plugins_for_hook(
        &self,
        hook: PluginHookKind,
        attachments: &[PluginAttachmentConfig],
        domain: Option<&str>,
        node_id: Option<&str>,
    ) -> Vec<BoundPlugin> {
        let mut out = Vec::new();
        let dom_norm = domain.map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase());
        let inner = self.inner.read();
        for att in attachments {
            if !att.enabled {
                continue;
            }
            if !att.enabled_hooks.contains(&hook) {
                continue;
            }
            if !att.target_domains.is_empty() {
                let matched = dom_norm.as_deref().is_some_and(|h| {
                    att.target_domains.iter().any(|pat| {
                        let p = pat
                            .trim()
                            .trim_end_matches('.')
                            .trim_start_matches("*.")
                            .to_ascii_lowercase();
                        !p.is_empty() && (h == p || h.ends_with(&format!(".{p}")))
                    })
                });
                if !matched {
                    continue;
                }
            }
            if !att.target_node_ids.is_empty() {
                let matched =
                    node_id.is_some_and(|nid| att.target_node_ids.iter().any(|t| t == nid));
                if !matched {
                    continue;
                }
            }
            let key = AttachmentKey::from_att(att);
            let plugin = inner
                .attachment_runtimes
                .get(&key)
                .map(Arc::clone)
                .or_else(|| {
                    inner
                        .native_plugins
                        .get(&att.plugin_id)
                        .map(Arc::clone)
                        .or_else(|| {
                            inner
                                .enabled
                                .then(|| inner.wasm_plugins.get(&att.plugin_id).map(Arc::clone))
                                .flatten()
                        })
                });
            let Some(plugin) = plugin else {
                continue;
            };
            if !plugin.manifest().has_hook(hook) {
                continue;
            }
            out.push(BoundPlugin {
                plugin,
                config_json: att.config_json.clone(),
                secret_refs: att.secret_refs.clone(),
                priority: att.priority,
            });
        }
        out.sort_by_key(|b| b.priority);
        out
    }

    pub async fn invoke_strategy(
        self: &Arc<Self>,
        attachments: Vec<PluginAttachmentConfig>,
        mut req: PluginStrategyRequest,
    ) -> Option<PluginStrategyResponse> {
        let bound = self.plugins_for_hook(
            PluginHookKind::StrategyProvider,
            &attachments,
            req.host.as_deref(),
            None,
        );
        let first = bound.into_iter().next()?;
        req.config_json = first.config_json;
        tokio::task::spawn_blocking(move || first.plugin.recommend_strategy(&req).ok())
            .await
            .ok()
            .flatten()
    }

    pub async fn invoke_policy(
        self: &Arc<Self>,
        attachments: Vec<PluginAttachmentConfig>,
        mut req: PluginPolicyRequest,
    ) -> Vec<PluginPolicyResponse> {
        let bound = self.plugins_for_hook(
            PluginHookKind::PolicyHook,
            &attachments,
            req.domain.as_deref(),
            None,
        );
        if bound.is_empty() {
            return Vec::new();
        }
        tokio::task::spawn_blocking(move || {
            let mut out = Vec::with_capacity(bound.len());
            for b in bound {
                req.config_json = b.config_json;
                if let Ok(resp) = b.plugin.evaluate_policy(&req) {
                    out.push(resp);
                }
            }
            out
        })
        .await
        .unwrap_or_default()
    }

    pub async fn invoke_dns_resolve(
        self: &Arc<Self>,
        attachments: Vec<PluginAttachmentConfig>,
        mut req: PluginDnsResolveRequest,
    ) -> PluginDnsResolveResponse {
        let bound = self.plugins_for_hook(
            PluginHookKind::DnsHook,
            &attachments,
            Some(req.qname.as_str()),
            None,
        );
        if bound.is_empty() {
            return PluginDnsResolveResponse::Pass;
        }
        tokio::task::spawn_blocking(move || {
            for b in bound {
                req.config_json = b.config_json;
                if let Ok(resp) = b.plugin.resolve_dns(&req) {
                    if !matches!(resp, PluginDnsResolveResponse::Pass) {
                        return resp;
                    }
                }
            }
            PluginDnsResolveResponse::Pass
        })
        .await
        .unwrap_or(PluginDnsResolveResponse::Pass)
    }

    pub async fn invoke_dns_filter(
        self: &Arc<Self>,
        attachments: Vec<PluginAttachmentConfig>,
        mut req: PluginDnsFilterRequest,
    ) -> PluginDnsFilterResponse {
        let bound = self.plugins_for_hook(
            PluginHookKind::DnsHook,
            &attachments,
            Some(req.qname.as_str()),
            None,
        );
        if bound.is_empty() {
            return PluginDnsFilterResponse::Pass;
        }
        tokio::task::spawn_blocking(move || {
            for b in bound {
                req.config_json = b.config_json;
                if let Ok(resp) = b.plugin.filter_dns_response(&req) {
                    if !matches!(resp, PluginDnsFilterResponse::Pass) {
                        return resp;
                    }
                }
            }
            PluginDnsFilterResponse::Pass
        })
        .await
        .unwrap_or(PluginDnsFilterResponse::Pass)
    }

    pub async fn invoke_packet_outbound(
        self: &Arc<Self>,
        attachments: Vec<PluginAttachmentConfig>,
        meta: PacketMeta,
        data: Vec<u8>,
    ) -> Result<PacketAction, PluginError> {
        let bound = self.plugins_for_hook(
            PluginHookKind::PacketFilter,
            &attachments,
            meta.host.as_deref(),
            meta.node_id.as_deref(),
        );
        if bound.is_empty() {
            return Ok(PacketAction::PassThrough);
        }
        tokio::task::spawn_blocking(move || {
            let mut cur: Option<Vec<u8>> = None;
            for b in bound {
                let slice = cur.as_deref().unwrap_or(&data);
                match b.plugin.filter_packet_outbound(&meta, slice) {
                    Ok(PacketAction::PassThrough) => {}
                    Ok(PacketAction::Drop) => return Ok(PacketAction::Drop),
                    Ok(PacketAction::Modified(next)) => cur = Some(next),
                    Err(e) => return Err(e),
                }
            }
            Ok(cur.map_or(PacketAction::PassThrough, PacketAction::Modified))
        })
        .await
        .map_err(|e| PluginError::WasmTrap(format!("packet outbound join: {e}")))?
    }

    pub async fn invoke_packet_inbound(
        self: &Arc<Self>,
        attachments: Vec<PluginAttachmentConfig>,
        meta: PacketMeta,
        data: Vec<u8>,
    ) -> Result<PacketAction, PluginError> {
        let bound = self.plugins_for_hook(
            PluginHookKind::PacketFilter,
            &attachments,
            meta.host.as_deref(),
            meta.node_id.as_deref(),
        );
        if bound.is_empty() {
            return Ok(PacketAction::PassThrough);
        }
        tokio::task::spawn_blocking(move || {
            let mut cur: Option<Vec<u8>> = None;
            for b in bound {
                let slice = cur.as_deref().unwrap_or(&data);
                match b.plugin.filter_packet_inbound(&meta, slice) {
                    Ok(PacketAction::PassThrough) => {}
                    Ok(PacketAction::Drop) => return Ok(PacketAction::Drop),
                    Ok(PacketAction::Modified(next)) => cur = Some(next),
                    Err(e) => return Err(e),
                }
            }
            Ok(cur.map_or(PacketAction::PassThrough, PacketAction::Modified))
        })
        .await
        .map_err(|e| PluginError::WasmTrap(format!("packet inbound join: {e}")))?
    }

    pub async fn invoke_diagnostic(
        self: &Arc<Self>,
        attachments: Vec<PluginAttachmentConfig>,
        mut req: PluginDiagRequest,
    ) -> PluginDiagResponse {
        let bound =
            self.plugins_for_hook(PluginHookKind::DiagnosticProbe, &attachments, None, None);
        if bound.is_empty() {
            return PluginDiagResponse::default();
        }
        tokio::task::spawn_blocking(move || {
            let mut checks = Vec::new();
            for b in bound {
                req.config_json = b.config_json;
                if let Ok(resp) = b.plugin.run_diagnostic(&req) {
                    checks.extend(resp.checks);
                }
            }
            PluginDiagResponse { checks }
        })
        .await
        .unwrap_or_default()
    }

    pub async fn invoke_autotune(
        self: &Arc<Self>,
        attachments: Vec<PluginAttachmentConfig>,
        mut req: PluginAutoTuneRequest,
    ) -> Vec<PluginAutoTuneResponse> {
        let bound =
            self.plugins_for_hook(PluginHookKind::AutoTuneAdvisor, &attachments, None, None);
        if bound.is_empty() {
            return Vec::new();
        }
        tokio::task::spawn_blocking(move || {
            let mut out = Vec::new();
            for b in bound {
                req.config_json = b.config_json;
                if let Ok(resp) = b.plugin.advise_autotune(&req) {
                    out.push(resp);
                }
            }
            out
        })
        .await
        .unwrap_or_default()
    }

    pub async fn invoke_subscription_parse(
        self: &Arc<Self>,
        attachments: Vec<PluginAttachmentConfig>,
        mut req: PluginSubscriptionParseRequest,
    ) -> PluginSubscriptionParseResponse {
        let bound =
            self.plugins_for_hook(PluginHookKind::SubscriptionParser, &attachments, None, None);
        if bound.is_empty() {
            return PluginSubscriptionParseResponse::default();
        }
        tokio::task::spawn_blocking(move || {
            let mut combined = PluginSubscriptionParseResponse::default();
            for b in bound {
                req.config_json = b.config_json;
                if let Ok(resp) = b.plugin.parse_subscription(&req) {
                    combined.uris.extend(resp.uris);
                    combined.nodes.extend(resp.nodes);
                    combined.warnings.extend(resp.warnings);
                }
            }
            combined
        })
        .await
        .unwrap_or_default()
    }

    /// Spawns a bounded non-blocking observer task so `EventObserver` plugins never stall packet routing.
    pub fn spawn_event_dispatcher(
        self: &Arc<Self>,
        attachments: Arc<RwLock<Vec<PluginAttachmentConfig>>>,
    ) -> mpsc::Sender<PluginEventNotice> {
        let (tx, mut rx) = mpsc::channel::<PluginEventNotice>(64);
        let reg = Arc::clone(self);
        tokio::spawn(async move {
            while let Some(ev) = rx.recv().await {
                let atts = attachments.read().clone();
                let observers =
                    reg.plugins_for_hook(PluginHookKind::EventObserver, &atts, None, None);
                if observers.is_empty() {
                    continue;
                }
                let _ = tokio::task::spawn_blocking(move || {
                    for b in observers {
                        b.plugin.observe_event(&ev);
                    }
                })
                .await;
            }
        });
        tx
    }
}
