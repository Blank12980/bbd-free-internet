use bootfi_model::{
    sanitize_imported_profile, validate_profile, validate_profile_with_plugin_trust, NodeConfig,
    NodeKind, PluginAttachmentConfig, PluginNodeConfig, ProfileConfig, SUPPORTED_SCHEMA_VERSION,
};
use bootfi_plugin_api::PluginHookKind;
use std::collections::BTreeMap;

#[test]
fn legacy_v1_profile_json_remains_compatible() {
    let legacy = r#"{
      "schema_version": 1,
      "profile_id": "legacy",
      "name": "Legacy",
      "revision": 1,
      "kill_switch": "selective",
      "scope": { "mode": "all_apps" },
      "default_rule": { "kind": "auto", "quality": "default", "allow_direct": true, "allowed_nodes": [] },
      "app_rules": {},
      "nodes": [{ "id": "direct", "name": "Direct", "enabled": true, "priority": 100, "kind": { "type": "direct" } }],
      "dns": { "mode": "system_tunnel" },
      "lan_policy": "block",
      "captive_portal_policy": { "mode": "block_until_user_action" },
      "mtu": { "tun_mtu": 1420, "wireguard_mtu": 1280 },
      "auto_routing": true,
      "allow_ipv6": true
    }"#;
    let parsed: ProfileConfig = match serde_json::from_str(legacy) {
        Ok(p) => p,
        Err(e) => panic!("legacy v1 parse failed: {e}"),
    };
    assert_eq!(parsed.schema_version, SUPPORTED_SCHEMA_VERSION);
    assert!(parsed.plugins.is_empty());
    assert!(validate_profile(&parsed, "org.bootfi.android").valid);
}

#[test]
fn plugin_node_and_attachments_validate_strictly() {
    let mut profile = ProfileConfig::default();
    let mut secret_refs = BTreeMap::new();
    secret_refs.insert("obfs_key".to_string(), "sec_plugin_1".to_string());
    profile.nodes.push(NodeConfig {
        id: "plug1".to_string(),
        name: "XOR Plugin Node".to_string(),
        enabled: true,
        priority: 10,
        kind: NodeKind::Plugin(PluginNodeConfig {
            plugin_id: "org.bootfi.example.xor-obfs".to_string(),
            config_json: r#"{"key_byte":90}"#.to_string(),
            secret_refs: secret_refs.clone(),
            supports_tcp: true,
            supports_udp: false,
            is_encrypted_tunnel: true,
            allow_ipv6: false,
            remote_dns: false,
            desync_mode: bootfi_model::TcpDesyncMode::Auto,
        }),
    });
    profile.plugins.push(PluginAttachmentConfig {
        plugin_id: "org.bootfi.example.smart-route".to_string(),
        enabled: true,
        priority: 20,
        enabled_hooks: vec![PluginHookKind::PolicyHook, PluginHookKind::DnsHook],
        config_json: r#"{"blocked_domains":["ads.example"]}"#.to_string(),
        secret_refs,
        target_domains: vec!["*.example".to_string()],
        target_node_ids: vec!["plug1".to_string()],
    });
    // Unverified plugin nodes must NEVER be trusted as encrypted tunnels via raw JSON alone.
    assert!(!validate_profile(&profile, "org.bootfi.android").valid);
    assert!(!profile.nodes[1].kind.is_protected_tunnel());
    assert!(profile.nodes[1].kind.is_external_node());
    assert!(
        validate_profile_with_plugin_trust(&profile, "org.bootfi.android", |id| {
            id == "org.bootfi.example.xor-obfs"
        })
        .valid
    );
    assert!(profile.nodes[1]
        .kind
        .is_protected_tunnel_verified(|id| id == "org.bootfi.example.xor-obfs"));

    // Importing a profile always clears `is_encrypted_tunnel` on plugin nodes.
    let sanitized = sanitize_imported_profile(&profile, "org.bootfi.android");
    assert!(validate_profile(&sanitized, "org.bootfi.android").valid);
    assert!(!sanitized.nodes[1].kind.is_protected_tunnel());
    if let NodeKind::Plugin(ref p) = sanitized.nodes[1].kind {
        assert!(!p.is_encrypted_tunnel);
    } else {
        panic!("expected plugin node");
    }

    // Roundtrip JSON serialization preserves everything.
    let encoded = match serde_json::to_string(&profile) {
        Ok(s) => s,
        Err(e) => panic!("serialize failed: {e}"),
    };
    let decoded: ProfileConfig = match serde_json::from_str(&encoded) {
        Ok(p) => p,
        Err(e) => panic!("deserialize failed: {e}"),
    };
    assert_eq!(decoded, profile);

    // Invalid plugin_id (path traversal) and bad config JSON must fail validation.
    let mut bad = profile.clone();
    bad.plugins[0].plugin_id = "../evil".to_string();
    bad.plugins[0].config_json = "not-json".to_string();
    let report = validate_profile(&bad, "org.bootfi.android");
    assert!(!report.valid);
    assert!(report.errors.len() >= 2);
}
