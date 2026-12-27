use bootfi_plugin_sdk::{
    export_bootfi_plugin, GuestPlugin, Host, PluginAutoTuneRequest, PluginAutoTuneResponse,
    PluginCapability, PluginConfigFieldSchema, PluginDnsResolveRequest, PluginDnsResolveResponse,
    PluginError, PluginEventNotice, PluginFieldType, PluginHookKind, PluginInitPayload,
    PluginManifest, PluginNetworkScope, PluginParsedNode, PluginPolicyRequest,
    PluginPolicyResponse, PluginResourceLimits, PluginStrategyRequest, PluginStrategyResponse,
    PluginSubscriptionParseRequest, PluginSubscriptionParseResponse, PLUGIN_ABI_VERSION,
    PLUGIN_BUNDLE_FORMAT,
};
use serde::{Deserialize, Deserializer};
use std::collections::BTreeMap;
use std::net::IpAddr;

#[derive(Debug, Default, Clone, Deserialize)]
struct SmartRouteConfig {
    #[serde(default, deserialize_with = "deserialize_domain_list")]
    blocked_domains: Vec<String>,
    #[serde(default)]
    preferred_node_id: Option<String>,
    #[serde(default)]
    strategy_ir_hex: Option<String>,
    #[serde(default)]
    fallback_desync_mode: Option<String>,
}

fn deserialize_domain_list<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum StringOrVec {
        Vec(Vec<String>),
        Str(String),
    }
    match Option::<StringOrVec>::deserialize(deserializer)? {
        None => Ok(Vec::new()),
        Some(StringOrVec::Vec(v)) => Ok(v),
        Some(StringOrVec::Str(s)) => Ok(s
            .split([',', '\n', ';'])
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .map(str::to_string)
            .collect()),
    }
}

fn parse_custom_host_port(host_port: &str) -> Result<(String, u16), String> {
    let trimmed = host_port.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((ip_str, after)) = rest.split_once(']') else {
            return Err("unclosed IPv6 bracket".to_string());
        };
        let ip: IpAddr = ip_str
            .parse()
            .map_err(|_| format!("invalid IPv6 address '{ip_str}'"))?;
        if !ip.is_ipv6() {
            return Err(format!("expected IPv6 literal inside brackets: '{ip_str}'"));
        }
        let port = if after.is_empty() {
            443
        } else if let Some(port_s) = after.strip_prefix(':') {
            let p = port_s
                .parse::<u16>()
                .map_err(|_| format!("invalid port '{port_s}'"))?;
            if p == 0 {
                return Err("port 0 is not allowed".to_string());
            }
            p
        } else {
            return Err(format!(
                "unexpected trailing text '{after}' after IPv6 host"
            ));
        };
        return Ok((format!("[{ip}]"), port));
    }
    let (host, port) = if let Some((h, port_s)) = trimmed.rsplit_once(':') {
        if h.contains(':') {
            return Err(format!("unbracketed IPv6 literal '{trimmed}'"));
        }
        let p = port_s
            .parse::<u16>()
            .map_err(|_| format!("invalid port '{port_s}'"))?;
        if p == 0 {
            return Err("port 0 is not allowed".to_string());
        }
        (h.trim(), p)
    } else {
        (trimmed, 443)
    };
    if host.is_empty()
        || host.len() > 253
        || host
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'/' | b'?' | b'#' | b'@' | b'\\'))
    {
        return Err(format!("invalid host '{host}'"));
    }
    Ok((host.to_string(), port))
}

#[derive(Default)]
pub struct SmartRoutePlugin {
    base_cfg: SmartRouteConfig,
}

impl SmartRoutePlugin {
    fn effective_cfg(&self, raw: &str) -> SmartRouteConfig {
        if raw.trim().is_empty() {
            return self.base_cfg.clone();
        }
        serde_json::from_str::<SmartRouteConfig>(raw).unwrap_or_else(|_| self.base_cfg.clone())
    }

    fn is_blocked_domain(cfg: &SmartRouteConfig, domain: &str) -> bool {
        let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if d.is_empty() {
            return false;
        }
        cfg.blocked_domains.iter().any(|pat| {
            let p = pat
                .trim()
                .trim_end_matches('.')
                .trim_start_matches("*.")
                .to_ascii_lowercase();
            !p.is_empty() && (d == p || d.ends_with(&format!(".{p}")))
        })
    }
}

impl GuestPlugin for SmartRoutePlugin {
    fn manifest(&self) -> PluginManifest {
        PluginManifest {
            format: PLUGIN_BUNDLE_FORMAT.to_string(),
            abi_version: PLUGIN_ABI_VERSION,
            id: "org.bootfi.example.smart-route".to_string(),
            name: "Smart Route & Policy Example".to_string(),
            version: "1.0.0".to_string(),
            author: "BootFI".to_string(),
            description:
                "Reference Strategy IR, Policy, DNS, AutoTune, Subscription, and Observer plugin"
                    .to_string(),
            license: "Apache-2.0".to_string(),
            homepage: None,
            capabilities: vec![
                PluginCapability::StrategyProvider,
                PluginCapability::PolicyHook,
                PluginCapability::DnsHook,
                PluginCapability::AutoTuneAdvisor,
                PluginCapability::SubscriptionParser,
                PluginCapability::EventObserver,
                PluginCapability::KvState,
                PluginCapability::Log,
            ],
            hooks: vec![
                PluginHookKind::StrategyProvider,
                PluginHookKind::PolicyHook,
                PluginHookKind::DnsHook,
                PluginHookKind::AutoTuneAdvisor,
                PluginHookKind::SubscriptionParser,
                PluginHookKind::EventObserver,
            ],
            config_schema: vec![
                PluginConfigFieldSchema {
                    key: "blocked_domains".to_string(),
                    label: "Blocked domains".to_string(),
                    description: "Comma-separated domains or *.suffix patterns to block"
                        .to_string(),
                    field_type: PluginFieldType::String,
                    required: false,
                    default_value: None,
                    enum_options: Vec::new(),
                },
                PluginConfigFieldSchema {
                    key: "preferred_node_id".to_string(),
                    label: "Preferred node ID".to_string(),
                    description: "Node promoted when already allowed by BootFI policy".to_string(),
                    field_type: PluginFieldType::String,
                    required: false,
                    default_value: None,
                    enum_options: Vec::new(),
                },
                PluginConfigFieldSchema {
                    key: "strategy_ir_hex".to_string(),
                    label: "Strategy IR v1 bytecode".to_string(),
                    description: "Optional canonical v1:<hex> string returned by StrategyProvider"
                        .to_string(),
                    field_type: PluginFieldType::String,
                    required: false,
                    default_value: Some("v1:1121100200".to_string()),
                    enum_options: Vec::new(),
                },
                PluginConfigFieldSchema {
                    key: "fallback_desync_mode".to_string(),
                    label: "Fallback desync mode".to_string(),
                    description: "Named TcpDesyncMode returned when no IR is set".to_string(),
                    field_type: PluginFieldType::Enum,
                    required: false,
                    default_value: Some("early_two".to_string()),
                    enum_options: vec![
                        "early_two".to_string(),
                        "early_four".to_string(),
                        "early_name".to_string(),
                        "raw_split".to_string(),
                    ],
                },
            ],
            network_scope: PluginNetworkScope::default(),
            limits: PluginResourceLimits::default(),
            min_core_version: Some("1.6.2".to_string()),
            wasm_sha256_hex: String::new(),
        }
    }

    fn init(&mut self, payload: &PluginInitPayload) -> Result<(), PluginError> {
        self.base_cfg = if payload.config_json.trim().is_empty() {
            SmartRouteConfig::default()
        } else {
            serde_json::from_str::<SmartRouteConfig>(&payload.config_json).unwrap_or_default()
        };
        Ok(())
    }

    fn recommend_strategy(
        &mut self,
        req: &PluginStrategyRequest,
    ) -> Result<PluginStrategyResponse, PluginError> {
        let cfg = self.effective_cfg(&req.config_json);
        Ok(PluginStrategyResponse {
            strategy_ir_hex: cfg.strategy_ir_hex,
            desync_mode: cfg.fallback_desync_mode,
            reason: Some("smart-route-plugin recommendation".to_string()),
            ..PluginStrategyResponse::default()
        })
    }

    fn evaluate_policy(
        &mut self,
        req: &PluginPolicyRequest,
    ) -> Result<PluginPolicyResponse, PluginError> {
        let cfg = self.effective_cfg(&req.config_json);
        if let Some(ref dom) = req.domain {
            if Self::is_blocked_domain(&cfg, dom) {
                return Ok(PluginPolicyResponse::Block {
                    reason: Some("blocked by smart-route-plugin domain list".to_string()),
                });
            }
        }
        if let Some(ref pref) = cfg.preferred_node_id {
            if req.candidates.iter().any(|c| c == pref) {
                return Ok(PluginPolicyResponse::PreferNode {
                    node_id: pref.clone(),
                    reason: Some("promoted by smart-route-plugin".to_string()),
                });
            }
        }
        Ok(PluginPolicyResponse::Pass)
    }

    fn resolve_dns(
        &mut self,
        req: &PluginDnsResolveRequest,
    ) -> Result<PluginDnsResolveResponse, PluginError> {
        let cfg = self.effective_cfg(&req.config_json);
        if Self::is_blocked_domain(&cfg, &req.qname) {
            return Ok(PluginDnsResolveResponse::BlockNxdomain);
        }
        Ok(PluginDnsResolveResponse::Pass)
    }

    fn advise_autotune(
        &mut self,
        req: &PluginAutoTuneRequest,
    ) -> Result<PluginAutoTuneResponse, PluginError> {
        let cfg = self.effective_cfg(&req.config_json);
        let mut recommended_strategies = BTreeMap::new();
        let mut recommended_ir_hex = BTreeMap::new();
        for svc in &req.failed_services {
            if let Some(ref mode) = cfg.fallback_desync_mode {
                recommended_strategies.insert(svc.clone(), mode.clone());
            }
            if let Some(ref ir) = cfg.strategy_ir_hex {
                recommended_ir_hex.insert(svc.clone(), ir.clone());
            }
        }
        Ok(PluginAutoTuneResponse {
            recommended_strategies,
            recommended_ir_hex,
            penalize_strategies: BTreeMap::new(),
            preferred_node_id: cfg.preferred_node_id,
            reason: Some("advised by smart-route-plugin".to_string()),
        })
    }

    fn parse_subscription(
        &mut self,
        req: &PluginSubscriptionParseRequest,
    ) -> Result<PluginSubscriptionParseResponse, PluginError> {
        let mut uris = Vec::new();
        let mut nodes = Vec::new();
        let mut warnings = Vec::new();
        let max_entries = req.max_entries.max(1) as usize;
        for (line_no, line) in req.raw_content.lines().enumerate() {
            if uris.len() >= max_entries {
                break;
            }
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("bootfi-custom://") {
                let (host_port, label) = rest.split_once('#').unwrap_or((rest, "custom-node"));
                match parse_custom_host_port(host_port) {
                    Ok((host, port)) => {
                        let uri = format!("https://{host}:{port}");
                        let clean_host = host.trim_start_matches('[').trim_end_matches(']');
                        uris.push(uri.clone());
                        nodes.push(PluginParsedNode {
                            name: label.to_string(),
                            protocol: "https_proxy".to_string(),
                            uri: Some(uri),
                            host: Some(clean_host.to_string()),
                            port: Some(port),
                            extra_json: None,
                        });
                    }
                    Err(reason) => {
                        warnings.push(format!(
                            "line {}: skipped invalid entry ({reason})",
                            line_no + 1
                        ));
                    }
                }
            }
        }
        Ok(PluginSubscriptionParseResponse {
            uris,
            nodes,
            warnings,
        })
    }

    fn observe_event(&mut self, _event: &PluginEventNotice) {
        let count = Host::kv_get("event_count")
            .ok()
            .flatten()
            .and_then(|b| std::str::from_utf8(&b).ok()?.parse::<u64>().ok())
            .unwrap_or(0)
            + 1;
        let _ = Host::kv_set("event_count", count.to_string().as_bytes());
    }
}

export_bootfi_plugin!(SmartRoutePlugin);

#[cfg(test)]
mod tests {
    use super::*;
    use bootfi_plugin_sdk::{BootfiPlugin, NativePluginAdapter};

    #[test]
    fn smart_route_hooks_work_via_native_adapter() {
        let adapter = NativePluginAdapter::new(SmartRoutePlugin::default());
        let cfg = r#"{"blocked_domains":["*.tracker.test"],"preferred_node_id":"wg1","strategy_ir_hex":"v1:1202","fallback_desync_mode":"early_two"}"#;
        let pol_block = adapter.evaluate_policy(&PluginPolicyRequest {
            domain: Some("ads.tracker.test".to_string()),
            config_json: cfg.to_string(),
            ..PluginPolicyRequest::default()
        });
        assert!(matches!(pol_block, Ok(PluginPolicyResponse::Block { .. })));

        let pol_pref = adapter.evaluate_policy(&PluginPolicyRequest {
            domain: Some("example.com".to_string()),
            candidates: vec!["direct".to_string(), "wg1".to_string()],
            config_json: cfg.to_string(),
            ..PluginPolicyRequest::default()
        });
        assert!(matches!(
            pol_pref,
            Ok(PluginPolicyResponse::PreferNode { node_id, .. }) if node_id == "wg1"
        ));

        let dns = adapter.resolve_dns(&PluginDnsResolveRequest {
            qname: "sub.tracker.test".to_string(),
            config_json: cfg.to_string(),
            ..PluginDnsResolveRequest::default()
        });
        assert!(matches!(dns, Ok(PluginDnsResolveResponse::BlockNxdomain)));

        let sub = adapter.parse_subscription(&PluginSubscriptionParseRequest {
            raw_content: "bootfi-custom://edge.example.org:8443#Edge1\n".to_string(),
            max_entries: 16,
            ..PluginSubscriptionParseRequest::default()
        });
        match sub {
            Ok(resp) => {
                assert_eq!(resp.uris, vec!["https://edge.example.org:8443"]);
                assert_eq!(resp.nodes.len(), 1);
                assert_eq!(resp.nodes[0].name, "Edge1");
            }
            Err(e) => panic!("parse_subscription failed: {e}"),
        }
    }
}
