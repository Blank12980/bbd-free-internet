use crate::error::PluginError;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// Current portable plugin ABI version.
pub const PLUGIN_ABI_VERSION: u32 = 1;
/// Canonical bundle format identifier for `.bfplug` JSON files.
pub const PLUGIN_BUNDLE_FORMAT: &str = "bootfi.plugin/v1";
/// Maximum decoded `.wasm` payload size (4 MiB).
pub const MAX_PLUGIN_WASM_BYTES: usize = 4 * 1024 * 1024;
/// Maximum serialized JSON request/response payload exchanged across the plugin boundary.
pub const MAX_PLUGIN_JSON_BYTES: usize = 256 * 1024;
/// Maximum serialized per-node or per-attachment plugin configuration JSON size.
pub const MAX_PLUGIN_CONFIG_JSON_BYTES: usize = 32 * 1024;
/// Minimum linear memory allocated to WASM plugins (2 pages = 128 KiB).
pub const MIN_PLUGIN_MEMORY_BYTES: u32 = 128 * 1024;
/// Default linear memory cap for WASM plugins (4 MiB).
pub const DEFAULT_PLUGIN_MEMORY_BYTES: u32 = 4 * 1024 * 1024;
/// Hard ceiling for WASM plugin linear memory (16 MiB).
pub const MAX_PLUGIN_MEMORY_BYTES: u32 = 16 * 1024 * 1024;
/// Default deterministic instruction fuel budget per invocation.
pub const DEFAULT_PLUGIN_FUEL_PER_CALL: u64 = 2_000_000;
/// Hard ceiling for instruction fuel budget per invocation.
pub const MAX_PLUGIN_FUEL_PER_CALL: u64 = 50_000_000;
/// Default wall-clock deadline per plugin invocation (ms).
pub const DEFAULT_PLUGIN_TIMEOUT_MS: u32 = 5_000;
/// Hard ceiling for wall-clock deadline per plugin invocation (ms).
pub const MAX_PLUGIN_TIMEOUT_MS: u32 = 15_000;
/// Default concurrent open host sockets per plugin instance.
pub const DEFAULT_PLUGIN_MAX_SOCKETS: u16 = 8;
/// Hard ceiling for concurrent open host sockets per plugin instance.
pub const MAX_PLUGIN_MAX_SOCKETS: u16 = 32;
/// Maximum number of plugin attachments allowed on one `ProfileConfig`.
pub const MAX_PROFILE_PLUGIN_ATTACHMENTS: usize = 32;
/// Maximum number of KV keys allowed per plugin instance.
pub const MAX_PLUGIN_KV_KEYS: usize = 128;
/// Maximum total KV storage bytes per plugin instance (256 KiB).
pub const MAX_PLUGIN_KV_TOTAL_BYTES: usize = 256 * 1024;
/// Domain separation prefix used when signing and verifying `.bfplug` bundles with Ed25519.
pub const PLUGIN_SIGNATURE_DOMAIN: &[u8] = b"bootfi-plugin-v1\0";

/// Explicit capability permissions declared in `PluginManifest` and enforced by the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginCapability {
    TransportTcp,
    TransportUdp,
    StreamTransform,
    PacketFilter,
    StrategyProvider,
    PolicyHook,
    DnsHook,
    DiagnosticProbe,
    AutoTuneAdvisor,
    SubscriptionParser,
    EventObserver,
    NetTcp,
    NetUdp,
    NetTls,
    DnsResolve,
    CryptoRandom,
    KvState,
    Clock,
    Log,
}

/// Extension hooks a plugin can implement and attach to a BootFI profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginHookKind {
    TransportTcp,
    TransportUdp,
    StreamTransform,
    PacketFilter,
    StrategyProvider,
    PolicyHook,
    DnsHook,
    DiagnosticProbe,
    AutoTuneAdvisor,
    SubscriptionParser,
    EventObserver,
}

impl PluginHookKind {
    /// Returns the manifest capability required to register/invoke this hook.
    pub const fn required_capability(self) -> PluginCapability {
        match self {
            Self::TransportTcp => PluginCapability::TransportTcp,
            Self::TransportUdp => PluginCapability::TransportUdp,
            Self::StreamTransform => PluginCapability::StreamTransform,
            Self::PacketFilter => PluginCapability::PacketFilter,
            Self::StrategyProvider => PluginCapability::StrategyProvider,
            Self::PolicyHook => PluginCapability::PolicyHook,
            Self::DnsHook => PluginCapability::DnsHook,
            Self::DiagnosticProbe => PluginCapability::DiagnosticProbe,
            Self::AutoTuneAdvisor => PluginCapability::AutoTuneAdvisor,
            Self::SubscriptionParser => PluginCapability::SubscriptionParser,
            Self::EventObserver => PluginCapability::EventObserver,
        }
    }
}

/// Field type used by dynamic plugin configuration forms in UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginFieldType {
    String,
    Integer,
    Boolean,
    Enum,
    SecretRef,
    HostPort,
}

/// Schema descriptor for a single user-configurable plugin parameter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginConfigFieldSchema {
    pub key: String,
    pub label: String,
    #[serde(default)]
    pub description: String,
    pub field_type: PluginFieldType,
    #[serde(default)]
    pub required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_value: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enum_options: Vec<String>,
}

/// Explicit host/port egress boundaries enforced by the host net bridge for plugin sockets.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PluginNetworkScope {
    /// Allowed destination hosts (exact domain, IP literal, or `*.suffix`). Empty means deny all
    /// unless the plugin is only using host-dialed sockets or explicitly lists `"*"`.
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    /// Allowed destination TCP/UDP ports. Empty allows any non-zero port.
    #[serde(default)]
    pub allowed_ports: Vec<u16>,
    /// Whether the plugin may connect to IPv6 addresses.
    #[serde(default)]
    pub allow_ipv6: bool,
}

fn default_max_memory_bytes() -> u32 {
    DEFAULT_PLUGIN_MEMORY_BYTES
}

fn default_fuel_per_call() -> u64 {
    DEFAULT_PLUGIN_FUEL_PER_CALL
}

fn default_call_timeout_ms() -> u32 {
    DEFAULT_PLUGIN_TIMEOUT_MS
}

fn default_max_concurrent_sockets() -> u16 {
    DEFAULT_PLUGIN_MAX_SOCKETS
}

/// Resource sandbox limits declared by the plugin and strictly clamped by the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginResourceLimits {
    #[serde(default = "default_max_memory_bytes")]
    pub max_memory_bytes: u32,
    #[serde(default = "default_fuel_per_call")]
    pub fuel_per_call: u64,
    #[serde(default = "default_call_timeout_ms")]
    pub call_timeout_ms: u32,
    #[serde(default = "default_max_concurrent_sockets")]
    pub max_concurrent_sockets: u16,
}

impl Default for PluginResourceLimits {
    fn default() -> Self {
        Self {
            max_memory_bytes: DEFAULT_PLUGIN_MEMORY_BYTES,
            fuel_per_call: DEFAULT_PLUGIN_FUEL_PER_CALL,
            call_timeout_ms: DEFAULT_PLUGIN_TIMEOUT_MS,
            max_concurrent_sockets: DEFAULT_PLUGIN_MAX_SOCKETS,
        }
    }
}

impl PluginResourceLimits {
    /// Returns a clamped copy guaranteed to fit within hard host safety ceilings.
    pub fn clamped(&self) -> Self {
        Self {
            max_memory_bytes: self
                .max_memory_bytes
                .clamp(MIN_PLUGIN_MEMORY_BYTES, MAX_PLUGIN_MEMORY_BYTES),
            fuel_per_call: self.fuel_per_call.clamp(10_000, MAX_PLUGIN_FUEL_PER_CALL),
            call_timeout_ms: self.call_timeout_ms.clamp(100, MAX_PLUGIN_TIMEOUT_MS),
            max_concurrent_sockets: self.max_concurrent_sockets.clamp(1, MAX_PLUGIN_MAX_SOCKETS),
        }
    }
}

fn default_bundle_format() -> String {
    PLUGIN_BUNDLE_FORMAT.to_string()
}

fn default_abi_version() -> u32 {
    PLUGIN_ABI_VERSION
}

/// Signed plugin metadata manifest describing identity, hooks, capabilities, schema, and limits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginManifest {
    #[serde(default = "default_bundle_format")]
    pub format: String,
    #[serde(default = "default_abi_version")]
    pub abi_version: u32,
    pub id: String,
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub author: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub license: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub homepage: Option<String>,
    #[serde(default)]
    pub capabilities: Vec<PluginCapability>,
    #[serde(default)]
    pub hooks: Vec<PluginHookKind>,
    #[serde(default)]
    pub config_schema: Vec<PluginConfigFieldSchema>,
    #[serde(default)]
    pub network_scope: PluginNetworkScope,
    #[serde(default)]
    pub limits: PluginResourceLimits,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_core_version: Option<String>,
    #[serde(default)]
    pub wasm_sha256_hex: String,
}

impl PluginManifest {
    /// Returns true if the manifest explicitly grants `cap`.
    pub fn has_capability(&self, cap: PluginCapability) -> bool {
        self.capabilities.contains(&cap)
    }

    /// Returns true if the manifest declares support for `hook`.
    pub fn has_hook(&self, hook: PluginHookKind) -> bool {
        self.hooks.contains(&hook) && self.has_capability(hook.required_capability())
    }
}

/// Portable `.bfplug` plugin distribution bundle (JSON format `bootfi.plugin/v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginBundle {
    #[serde(default = "default_bundle_format")]
    pub format: String,
    pub manifest: PluginManifest,
    pub wasm_base64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_pubkey_hex: Option<String>,
}

/// Trust evaluation policy passed to the host loader.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PluginTrustPolicy {
    #[serde(default)]
    pub allow_unsigned_dev: bool,
    #[serde(default)]
    pub trusted_signer_pubkeys_hex: Vec<String>,
    #[serde(default)]
    pub pinned_dev_sha256_hex: Vec<String>,
}

/// Trust verification outcome for an inspected or loaded plugin bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum PluginTrustStatus {
    VerifiedSigned { signer_pubkey_hex: String },
    UnsignedDevPinned { bundle_sha256_hex: String },
    Untrusted { reason: String },
}

/// Runtime plugin payload passed across JNI alongside `ProfileConfig` and `SecretBundle`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PluginRuntimeSpec {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub trust: PluginTrustPolicy,
    #[serde(default)]
    pub bundles: Vec<PluginBundle>,
}

/// Validates plugin identifiers against `^[a-z0-9][a-z0-9._-]{1,63}$`.
/// Rejects path traversal tokens (`..`, `/`, `\`) and uppercase/whitespace characters.
pub fn validate_plugin_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    if bytes.len() < 2 || bytes.len() > 64 {
        return false;
    }
    if id.contains("..") {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    bytes.iter().all(|&b| {
        b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'_' || b == b'-'
    })
}

fn is_hex_len(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn has_unsafe_control_chars(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

/// Validates manifest structural invariants before compilation or signing.
pub fn validate_manifest(manifest: &PluginManifest) -> Result<(), PluginError> {
    if manifest.format != PLUGIN_BUNDLE_FORMAT {
        return Err(PluginError::InvalidManifest(format!(
            "unsupported manifest format '{}', expected '{PLUGIN_BUNDLE_FORMAT}'",
            manifest.format
        )));
    }
    if manifest.abi_version != PLUGIN_ABI_VERSION {
        return Err(PluginError::AbiMismatch(format!(
            "unsupported plugin abi_version {}, expected {PLUGIN_ABI_VERSION}",
            manifest.abi_version
        )));
    }
    if !validate_plugin_id(&manifest.id) {
        return Err(PluginError::InvalidId(manifest.id.clone()));
    }
    if manifest.name.trim().is_empty()
        || manifest.name.len() > 128
        || has_unsafe_control_chars(&manifest.name)
    {
        return Err(PluginError::InvalidManifest(
            "manifest name must be 1..=128 printable bytes".to_string(),
        ));
    }
    if manifest.version.trim().is_empty()
        || manifest.version.len() > 64
        || has_unsafe_control_chars(&manifest.version)
    {
        return Err(PluginError::InvalidManifest(
            "manifest version must be 1..=64 printable bytes".to_string(),
        ));
    }
    if manifest.description.len() > 2048 || has_unsafe_control_chars(&manifest.description) {
        return Err(PluginError::InvalidManifest(
            "manifest description exceeds 2048 bytes or contains control chars".to_string(),
        ));
    }
    if manifest.author.len() > 128 || has_unsafe_control_chars(&manifest.author) {
        return Err(PluginError::InvalidManifest(
            "manifest author exceeds 128 bytes or contains control chars".to_string(),
        ));
    }
    if manifest.license.len() > 64 || has_unsafe_control_chars(&manifest.license) {
        return Err(PluginError::InvalidManifest(
            "manifest license exceeds 64 bytes or contains control chars".to_string(),
        ));
    }
    if let Some(ref homepage) = manifest.homepage {
        let hp = homepage.trim();
        if hp.is_empty()
            || hp.len() > 512
            || has_unsafe_control_chars(hp)
            || hp.bytes().any(|b| b.is_ascii_whitespace())
            || !hp.starts_with("https://")
        {
            return Err(PluginError::InvalidManifest(
                "manifest homepage must be an https:// URL <= 512 bytes without whitespace or control chars".to_string(),
            ));
        }
    }
    if let Some(ref min_ver) = manifest.min_core_version {
        let mv = min_ver.trim();
        if mv.is_empty()
            || mv.len() > 32
            || has_unsafe_control_chars(mv)
            || !mv.contains('.')
            || !mv
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'+')
        {
            return Err(PluginError::InvalidManifest(
                "manifest min_core_version must be a valid version string <= 32 bytes".to_string(),
            ));
        }
    }
    if !manifest.wasm_sha256_hex.is_empty() && !is_hex_len(manifest.wasm_sha256_hex.trim(), 64) {
        return Err(PluginError::InvalidManifest(
            "wasm_sha256_hex must be empty or 64 hex chars".to_string(),
        ));
    }
    for hook in &manifest.hooks {
        if !manifest.has_capability(hook.required_capability()) {
            return Err(PluginError::CapabilityDenied(format!(
                "hook {:?} requires capability {:?}",
                hook,
                hook.required_capability()
            )));
        }
    }
    let mut seen_keys = std::collections::BTreeSet::new();
    for field in &manifest.config_schema {
        if field.key.trim().is_empty()
            || field.key.len() > 64
            || !field
                .key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
        {
            return Err(PluginError::InvalidManifest(format!(
                "invalid config_schema field key '{}'",
                field.key
            )));
        }
        if !seen_keys.insert(field.key.as_str()) {
            return Err(PluginError::InvalidManifest(format!(
                "duplicate config_schema field key '{}'",
                field.key
            )));
        }
        if field.label.trim().is_empty()
            || field.label.len() > 128
            || has_unsafe_control_chars(&field.label)
        {
            return Err(PluginError::InvalidManifest(format!(
                "config_schema field '{}' label must be 1..=128 printable bytes",
                field.key
            )));
        }
        if field.description.len() > 512 || has_unsafe_control_chars(&field.description) {
            return Err(PluginError::InvalidManifest(format!(
                "config_schema field '{}' description exceeds 512 bytes or contains control chars",
                field.key
            )));
        }
        if let Some(ref dv) = field.default_value {
            if dv.len() > 512 || has_unsafe_control_chars(dv) {
                return Err(PluginError::InvalidManifest(format!(
                    "config_schema field '{}' default_value exceeds 512 bytes or contains control chars",
                    field.key
                )));
            }
        }
        for opt in &field.enum_options {
            if opt.trim().is_empty() || opt.len() > 128 || has_unsafe_control_chars(opt) {
                return Err(PluginError::InvalidManifest(format!(
                    "config_schema field '{}' has invalid enum option",
                    field.key
                )));
            }
        }
        if field.field_type == PluginFieldType::Enum {
            if field.enum_options.is_empty() {
                return Err(PluginError::InvalidManifest(format!(
                    "enum config field '{}' must define enum_options",
                    field.key
                )));
            }
            if let Some(ref dv) = field.default_value {
                if !field.enum_options.contains(dv) {
                    return Err(PluginError::InvalidManifest(format!(
                        "enum config field '{}' default_value '{}' is not in enum_options",
                        field.key, dv
                    )));
                }
            }
        }
    }
    for host in &manifest.network_scope.allowed_hosts {
        let h = host.trim();
        if h.is_empty() || h.len() > 255 || has_unsafe_control_chars(h) || h.contains('/') {
            return Err(PluginError::InvalidManifest(format!(
                "invalid network_scope allowed_host '{host}'"
            )));
        }
    }
    if manifest.network_scope.allowed_ports.contains(&0) {
        return Err(PluginError::InvalidManifest(
            "network_scope allowed_ports must not contain 0".to_string(),
        ));
    }
    if manifest.limits.max_memory_bytes < MIN_PLUGIN_MEMORY_BYTES
        || manifest.limits.max_memory_bytes > MAX_PLUGIN_MEMORY_BYTES
    {
        return Err(PluginError::ResourceLimit(format!(
            "max_memory_bytes must be between {MIN_PLUGIN_MEMORY_BYTES} and {MAX_PLUGIN_MEMORY_BYTES}"
        )));
    }
    if manifest.limits.fuel_per_call < 10_000
        || manifest.limits.fuel_per_call > MAX_PLUGIN_FUEL_PER_CALL
    {
        return Err(PluginError::ResourceLimit(format!(
            "fuel_per_call must be between 10000 and {MAX_PLUGIN_FUEL_PER_CALL}"
        )));
    }
    if manifest.limits.call_timeout_ms < 100
        || manifest.limits.call_timeout_ms > MAX_PLUGIN_TIMEOUT_MS
    {
        return Err(PluginError::ResourceLimit(format!(
            "call_timeout_ms must be between 100 and {MAX_PLUGIN_TIMEOUT_MS}"
        )));
    }
    if manifest.limits.max_concurrent_sockets < 1
        || manifest.limits.max_concurrent_sockets > MAX_PLUGIN_MAX_SOCKETS
    {
        return Err(PluginError::ResourceLimit(format!(
            "max_concurrent_sockets must be between 1 and {MAX_PLUGIN_MAX_SOCKETS}"
        )));
    }
    Ok(())
}

fn canonicalize_value(value: Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut sorted = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k, canonicalize_value(v));
            }
            let mut out = serde_json::Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.into_iter().map(canonicalize_value).collect()),
        other => other,
    }
}

/// Produces deterministic compact JSON with recursively sorted object keys for Ed25519 signing.
pub fn canonical_manifest_json(manifest: &PluginManifest) -> Result<String, PluginError> {
    let val = serde_json::to_value(manifest)
        .map_err(|e| PluginError::InvalidManifest(format!("serialize manifest: {e}")))?;
    let canonical = canonicalize_value(val);
    serde_json::to_string(&canonical)
        .map_err(|e| PluginError::InvalidManifest(format!("encode canonical manifest: {e}")))
}

/// Validates a bounded JSON object string (used for plugin config JSON across API/model/host).
pub fn validate_plugin_config_json(
    raw: &str,
    max_bytes: usize,
    max_depth: usize,
) -> Result<(), PluginError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    if trimmed.len() > max_bytes {
        return Err(PluginError::Config(format!(
            "config_json exceeds {max_bytes} bytes"
        )));
    }
    let val: Value = serde_json::from_str(trimmed)
        .map_err(|e| PluginError::Config(format!("invalid config_json: {e}")))?;
    if !val.is_object() {
        return Err(PluginError::Config(
            "config_json must be a JSON object".to_string(),
        ));
    }
    fn check_depth(v: &Value, depth: usize, max_depth: usize) -> bool {
        if depth > max_depth {
            return false;
        }
        match v {
            Value::Object(map) => map.values().all(|c| check_depth(c, depth + 1, max_depth)),
            Value::Array(arr) => arr.iter().all(|c| check_depth(c, depth + 1, max_depth)),
            _ => true,
        }
    }
    if !check_depth(&val, 1, max_depth) {
        return Err(PluginError::Config(format!(
            "config_json exceeds max nesting depth {max_depth}"
        )));
    }
    Ok(())
}
