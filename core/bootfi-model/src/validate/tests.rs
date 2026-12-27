use super::*;
use crate::config::{LocalCompatProfile, NodeConfig, ProfileConfig};

#[test]
fn validate_cf_proxy_domains_rejects_malformed_and_telegram_hosts() {
    let mut prof = ProfileConfig::default();
    prof.nodes.push(NodeConfig {
        id: "compat".to_string(),
        name: "Compat".to_string(),
        enabled: true,
        priority: 10,
        kind: NodeKind::LocalCompat(LocalCompatProfile {
            telegram_cf_proxy_domains: vec![
                "pclead.co.uk".to_string(),
                "https://bad.example.com/path".to_string(),
                "web.telegram.org".to_string(),
                "162.159.136.232".to_string(),
            ],
            ..LocalCompatProfile::default()
        }),
    });
    let rep = validate_profile(&prof, "org.bootfi.android");
    assert!(!rep.valid);
    assert_eq!(rep.errors.len(), 3);
    assert_eq!(rep.errors[0].path, "nodes[1].telegram_cf_proxy_domains[1]");
    assert_eq!(rep.errors[1].path, "nodes[1].telegram_cf_proxy_domains[2]");
    assert_eq!(rep.errors[2].path, "nodes[1].telegram_cf_proxy_domains[3]");
}
