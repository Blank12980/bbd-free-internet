use crate::config::{
    AppRuleKind, DnsConfig, DomainDnsPolicy, DomainRouteAction, KillSwitchMode, NodeKind,
    ProfileConfig, ScopeConfig,
};
use base64::Engine as _;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::IpAddr;

/// Structured validation error pointing to the exact failing rule or node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationError {
    pub path: String,
    pub code: ValidationCode,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValidationCode {
    UnsupportedSchemaVersion,
    EmptyIdentifier,
    DuplicateNodeId,
    MissingNodeReference,
    NoTunnelForStrictRule,
    EmptyAllowList,
    OwnPackageInAllowList,
    InvalidMtu,
    InvalidAddress,
    InvalidKeyFormat,
    InvalidObfuscation,
    InsecurePlaintextAuth,
    EmptyDnsServers,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationReport {
    pub valid: bool,
    pub errors: Vec<ValidationError>,
}

/// Returns a copy of `profile` with `own_package_name` stripped from `AllowList` if present.
pub fn strip_own_package_from_allow_list(
    profile: &ProfileConfig,
    own_package_name: &str,
) -> ProfileConfig {
    let mut cloned = profile.clone();
    if let ScopeConfig::AllowList { packages } = &mut cloned.scope {
        packages.remove(own_package_name);
    }
    cloned
}

/// Validates a complete `ProfileConfig` fail-closed before activation or persistence.
pub fn validate_profile(profile: &ProfileConfig, own_package_name: &str) -> ValidationReport {
    let mut errors = Vec::new();

    if profile.schema_version == 0
        || profile.schema_version > crate::config::SUPPORTED_SCHEMA_VERSION
    {
        errors.push(ValidationError {
            path: "schema_version".to_string(),
            code: ValidationCode::UnsupportedSchemaVersion,
            message: format!(
                "Unsupported profile schema_version {} (supported: 1..={})",
                profile.schema_version,
                crate::config::SUPPORTED_SCHEMA_VERSION
            ),
        });
    }

    if profile.profile_id.trim().is_empty() {
        errors.push(ValidationError {
            path: "profile_id".to_string(),
            code: ValidationCode::EmptyIdentifier,
            message: "Profile identifier must not be empty".to_string(),
        });
    }

    if !(1280..=9000).contains(&profile.mtu.tun_mtu) {
        errors.push(ValidationError {
            path: "mtu.tun_mtu".to_string(),
            code: ValidationCode::InvalidMtu,
            message: "TUN MTU must be between 1280 and 9000 bytes".to_string(),
        });
    }
    if !(1280..=profile.mtu.tun_mtu).contains(&profile.mtu.wireguard_mtu) {
        errors.push(ValidationError {
            path: "mtu.wireguard_mtu".to_string(),
            code: ValidationCode::InvalidMtu,
            message: "WireGuard MTU must be between 1280 and tun_mtu".to_string(),
        });
    }

    match &profile.scope {
        ScopeConfig::AllowList { packages } => {
            if packages.is_empty() {
                errors.push(ValidationError {
                    path: "scope.packages".to_string(),
                    code: ValidationCode::EmptyAllowList,
                    message: "Allow-list scope must contain at least one application".to_string(),
                });
            }
            if !own_package_name.is_empty() && packages.contains(own_package_name) {
                errors.push(ValidationError {
                    path: "scope.packages".to_string(),
                    code: ValidationCode::OwnPackageInAllowList,
                    message: "BootFI's own package cannot be included in VPN AllowList".to_string(),
                });
            }
        }
        ScopeConfig::AllApps | ScopeConfig::DenyList { .. } => {}
    }

    let mut seen_nodes = BTreeSet::new();
    let mut enabled_nodes = BTreeSet::new();
    let mut has_enabled_protected_tunnel = false;

    for (idx, node) in profile.nodes.iter().enumerate() {
        let prefix = format!("nodes[{idx}]");
        if node.id.trim().is_empty() {
            errors.push(ValidationError {
                path: format!("{prefix}.id"),
                code: ValidationCode::EmptyIdentifier,
                message: "Node ID must not be empty".to_string(),
            });
            continue;
        }
        if !seen_nodes.insert(node.id.clone()) {
            errors.push(ValidationError {
                path: format!("{prefix}.id"),
                code: ValidationCode::DuplicateNodeId,
                message: format!("Duplicate node ID '{}'", node.id),
            });
        }
        if node.enabled {
            enabled_nodes.insert(node.id.clone());
            if node.kind.is_protected_tunnel() {
                has_enabled_protected_tunnel = true;
            }
        }

        match &node.kind {
            NodeKind::Direct => {}
            NodeKind::LocalCompat(lc) => {
                if let Some(mss) = lc.tcp_mss {
                    if !(88..=1460).contains(&mss) {
                        errors.push(ValidationError {
                            path: format!("{prefix}.tcp_mss"),
                            code: ValidationCode::InvalidMtu,
                            message: "LocalCompat TCP MSS must be between 88 and 1460 bytes"
                                .to_string(),
                        });
                    }
                }
                for (&dc_id, ip_str) in &lc.telegram_dc_ips {
                    if !(1..=5).contains(&dc_id) || ip_str.trim().parse::<IpAddr>().is_err() {
                        errors.push(ValidationError {
                            path: format!("{prefix}.telegram_dc_ips.{dc_id}"),
                            code: ValidationCode::InvalidAddress,
                            message: format!(
                                "Telegram DC override ({dc_id} -> '{ip_str}') requires DC 1..5 and a valid IP"
                            ),
                        });
                    }
                }
                if let Some(ref raw_relay) = lc.telegram_ws_relay_url {
                    if !is_valid_telegram_ws_relay_url(raw_relay) {
                        errors.push(ValidationError {
                            path: format!("{prefix}.telegram_ws_relay_url"),
                            code: ValidationCode::InvalidAddress,
                            message: "Telegram WS Relay URL must be a valid wss://, https://, ws://, or http:// host URL".to_string(),
                        });
                    }
                }
                for (dom_idx, raw_dom) in lc.telegram_cf_proxy_domains.iter().enumerate() {
                    if !is_valid_cf_proxy_domain(raw_dom) {
                        errors.push(ValidationError {
                            path: format!("{prefix}.telegram_cf_proxy_domains[{dom_idx}]"),
                            code: ValidationCode::InvalidAddress,
                            message: format!(
                                "CF Proxy domain '{raw_dom}' must be a valid non-Telegram hostname"
                            ),
                        });
                    }
                }
            }
            NodeKind::WireGuard(wg) => {
                if wg.endpoint_host.trim().is_empty() || wg.endpoint_port == 0 {
                    errors.push(ValidationError {
                        path: format!("{prefix}.endpoint"),
                        code: ValidationCode::InvalidAddress,
                        message: "WireGuard endpoint host and port are required".to_string(),
                    });
                }
                if !(1280..=profile.mtu.tun_mtu).contains(&wg.mtu) {
                    errors.push(ValidationError {
                        path: format!("{prefix}.mtu"),
                        code: ValidationCode::InvalidMtu,
                        message: "WireGuard node MTU must be between 1280 and tun_mtu".to_string(),
                    });
                }
                match base64::engine::general_purpose::STANDARD
                    .decode(wg.peer_public_key_b64.trim())
                {
                    Ok(bytes) if bytes.len() == 32 => {}
                    _ => errors.push(ValidationError {
                        path: format!("{prefix}.peer_public_key_b64"),
                        code: ValidationCode::InvalidKeyFormat,
                        message: "WireGuard peer public key must be 32-byte base64".to_string(),
                    }),
                }
                if wg.private_key_ref.trim().is_empty() {
                    errors.push(ValidationError {
                        path: format!("{prefix}.private_key_ref"),
                        code: ValidationCode::EmptyIdentifier,
                        message: "WireGuard private_key_ref is required".to_string(),
                    });
                }
                if wg.local_ipv4.is_none() && wg.local_ipv6.is_none() {
                    errors.push(ValidationError {
                        path: format!("{prefix}.local_ip"),
                        code: ValidationCode::InvalidAddress,
                        message: "At least one local WireGuard tunnel IP is required".to_string(),
                    });
                }
                if let Some(ref ip4) = wg.local_ipv4 {
                    if !is_valid_ipv4_or_cidr(ip4) {
                        errors.push(ValidationError {
                            path: format!("{prefix}.local_ipv4"),
                            code: ValidationCode::InvalidAddress,
                            message: format!("Invalid WireGuard local_ipv4 '{ip4}'"),
                        });
                    }
                }
                if let Some(ref ip6) = wg.local_ipv6 {
                    if !is_valid_ipv6_or_cidr(ip6) {
                        errors.push(ValidationError {
                            path: format!("{prefix}.local_ipv6"),
                            code: ValidationCode::InvalidAddress,
                            message: format!("Invalid WireGuard local_ipv6 '{ip6}'"),
                        });
                    }
                }
                for cidr in &wg.allowed_ips {
                    if cidr.parse::<IpNet>().is_err() {
                        errors.push(ValidationError {
                            path: format!("{prefix}.allowed_ips"),
                            code: ValidationCode::InvalidAddress,
                            message: format!("Invalid AllowedIPs CIDR '{cidr}'"),
                        });
                    }
                }
                if let Some(ref awg) = wg.obfuscation {
                    validate_awg_config(awg, &format!("{prefix}.obfuscation"), &mut errors);
                }
            }
            NodeKind::Socks5(s5) => {
                if s5.host.trim().is_empty() || s5.port == 0 || has_header_unsafe_chars(&s5.host) {
                    errors.push(ValidationError {
                        path: format!("{prefix}.host"),
                        code: ValidationCode::InvalidAddress,
                        message: "SOCKS5 host and non-zero port are required".to_string(),
                    });
                }
                if let Some(ref u) = s5.username {
                    if has_control_chars(u) {
                        errors.push(ValidationError {
                            path: format!("{prefix}.username"),
                            code: ValidationCode::InvalidAddress,
                            message: "SOCKS5 username must not contain control characters"
                                .to_string(),
                        });
                    }
                }
                if (s5.username.is_some() || s5.password_ref.is_some())
                    && !s5.allow_insecure_plaintext_auth
                {
                    errors.push(ValidationError {
                        path: format!("{prefix}.allow_insecure_plaintext_auth"),
                        code: ValidationCode::InsecurePlaintextAuth,
                        message: "Password auth on unencrypted SOCKS5 requires explicit opt-in"
                            .to_string(),
                    });
                }
            }
            NodeKind::HttpProxy(hp) => {
                if hp.host.trim().is_empty() || hp.port == 0 || has_header_unsafe_chars(&hp.host) {
                    errors.push(ValidationError {
                        path: format!("{prefix}.host"),
                        code: ValidationCode::InvalidAddress,
                        message: "HTTP proxy host and non-zero port are required".to_string(),
                    });
                }
                if let Some(ref u) = hp.username {
                    if has_control_chars(u) {
                        errors.push(ValidationError {
                            path: format!("{prefix}.username"),
                            code: ValidationCode::InvalidAddress,
                            message: "HTTP proxy username must not contain control characters"
                                .to_string(),
                        });
                    }
                }
                if (hp.username.is_some() || hp.password_ref.is_some())
                    && !hp.allow_insecure_plaintext_auth
                {
                    errors.push(ValidationError {
                        path: format!("{prefix}.allow_insecure_plaintext_auth"),
                        code: ValidationCode::InsecurePlaintextAuth,
                        message: "Password auth on unencrypted HTTP proxy requires explicit opt-in"
                            .to_string(),
                    });
                }
            }
            NodeKind::HttpsProxy(hsp) => {
                if hsp.host.trim().is_empty() || hsp.port == 0 || has_header_unsafe_chars(&hsp.host)
                {
                    errors.push(ValidationError {
                        path: format!("{prefix}.host"),
                        code: ValidationCode::InvalidAddress,
                        message: "HTTPS proxy host and non-zero port are required".to_string(),
                    });
                }
                if let Some(ref sni) = hsp.sni_override {
                    if has_header_unsafe_chars(sni) {
                        errors.push(ValidationError {
                            path: format!("{prefix}.sni_override"),
                            code: ValidationCode::InvalidAddress,
                            message:
                                "HTTPS proxy sni_override must not contain whitespace or control characters"
                                    .to_string(),
                        });
                    }
                }
                if let Some(ref u) = hsp.username {
                    if has_control_chars(u) {
                        errors.push(ValidationError {
                            path: format!("{prefix}.username"),
                            code: ValidationCode::InvalidAddress,
                            message: "HTTPS proxy username must not contain control characters"
                                .to_string(),
                        });
                    }
                }
            }
            NodeKind::WssRelay(wr) => {
                if !is_valid_wss_relay_url(&wr.url) {
                    errors.push(ValidationError {
                        path: format!("{prefix}.url"),
                        code: ValidationCode::InvalidAddress,
                        message: "WSS relay URL must be a valid wss:// or https:// URL".to_string(),
                    });
                }
                for (bidx, burl) in wr.backup_urls.iter().enumerate() {
                    if !is_valid_wss_relay_url(burl) {
                        errors.push(ValidationError {
                            path: format!("{prefix}.backup_urls[{bidx}]"),
                            code: ValidationCode::InvalidAddress,
                            message: "WSS backup_url must be a valid wss:// or https:// URL"
                                .to_string(),
                        });
                    }
                }
                if let Some(ref sni) = wr.sni_override {
                    if has_header_unsafe_chars(sni) {
                        errors.push(ValidationError {
                            path: format!("{prefix}.sni_override"),
                            code: ValidationCode::InvalidAddress,
                            message:
                                "WSS relay sni_override must not contain whitespace or control characters"
                                    .to_string(),
                        });
                    }
                }
            }
            NodeKind::Vless(v) => {
                if v.host.trim().is_empty() || v.port == 0 || has_header_unsafe_chars(&v.host) {
                    errors.push(ValidationError {
                        path: format!("{prefix}.host"),
                        code: ValidationCode::InvalidAddress,
                        message: "VLESS host and non-zero port are required".to_string(),
                    });
                }
                if has_header_unsafe_chars(&v.sni) {
                    errors.push(ValidationError {
                        path: format!("{prefix}.sni"),
                        code: ValidationCode::InvalidAddress,
                        message: "VLESS sni must not contain whitespace or control characters"
                            .to_string(),
                    });
                }
                if let Some(ref hh) = v.host_header {
                    if has_header_unsafe_chars(hh) {
                        errors.push(ValidationError {
                            path: format!("{prefix}.host_header"),
                            code: ValidationCode::InvalidAddress,
                            message:
                                "VLESS host_header must not contain whitespace or control characters"
                                    .to_string(),
                        });
                    }
                }
                if let Some(ref p) = v.path {
                    if has_header_unsafe_chars(p) {
                        errors.push(ValidationError {
                            path: format!("{prefix}.path"),
                            code: ValidationCode::InvalidAddress,
                            message: "VLESS path must not contain whitespace or control characters"
                                .to_string(),
                        });
                    }
                }
                if v.uuid_ref.trim().is_empty() {
                    errors.push(ValidationError {
                        path: format!("{prefix}.uuid_ref"),
                        code: ValidationCode::InvalidKeyFormat,
                        message: "VLESS uuid_ref is required".to_string(),
                    });
                }
                if let Some(ref pbk) = v.reality_public_key_b64 {
                    let trimmed = pbk.trim();
                    let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
                        .decode(trimmed)
                        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(trimmed))
                        .or_else(|_| {
                            base64::engine::general_purpose::STANDARD_NO_PAD.decode(trimmed)
                        });
                    if trimmed.is_empty()
                        || !matches!(decoded, Ok(ref b) if b.len() == 32 && b.iter().any(|&x| x != 0))
                    {
                        errors.push(ValidationError {
                            path: format!("{prefix}.reality_public_key_b64"),
                            code: ValidationCode::InvalidKeyFormat,
                            message: "REALITY public key must be a non-zero 32-byte base64 key"
                                .to_string(),
                        });
                    }
                }
                if let Some(ref sid) = v.reality_short_id_hex {
                    let t = sid.trim();
                    if !t.is_empty()
                        && (t.len() > 16
                            || t.len() % 2 != 0
                            || !t.bytes().all(|b| b.is_ascii_hexdigit()))
                    {
                        errors.push(ValidationError {
                            path: format!("{prefix}.reality_short_id_hex"),
                            code: ValidationCode::InvalidKeyFormat,
                            message: "REALITY short_id must be <= 16 even hex characters"
                                .to_string(),
                        });
                    }
                }
                if let Some(dl) = v
                    .download_url
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    if !is_valid_https_url(dl) {
                        errors.push(ValidationError {
                            path: format!("{prefix}.download_url"),
                            code: ValidationCode::InvalidAddress,
                            message: "VLESS XHTTP download_url must be a valid https:// URL"
                                .to_string(),
                        });
                    }
                }
            }
            NodeKind::Hysteria2(h2) => {
                if h2.host.trim().is_empty() || h2.port == 0 || has_header_unsafe_chars(&h2.host) {
                    errors.push(ValidationError {
                        path: prefix.clone(),
                        code: ValidationCode::InvalidAddress,
                        message: "Hysteria2 node requires non-empty host and port > 0".to_string(),
                    });
                }
                if has_header_unsafe_chars(&h2.sni) {
                    errors.push(ValidationError {
                        path: format!("{prefix}.sni"),
                        code: ValidationCode::InvalidAddress,
                        message: "Hysteria2 sni must not contain whitespace or control characters"
                            .to_string(),
                    });
                }
                if h2.password_ref.trim().is_empty() {
                    errors.push(ValidationError {
                        path: format!("{prefix}.password_ref"),
                        code: ValidationCode::EmptyIdentifier,
                        message: "Hysteria2 requires password_ref".to_string(),
                    });
                }
                if let Some(pin) = h2
                    .pin_sha256_hex
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let clean: String = pin.chars().filter(|c| *c != ':').collect();
                    if clean.len() != 64 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
                        errors.push(ValidationError {
                            path: format!("{prefix}.pin_sha256_hex"),
                            code: ValidationCode::InvalidKeyFormat,
                            message: "Hysteria2 pin_sha256_hex must be 64 hex characters"
                                .to_string(),
                        });
                    }
                }
                if let Some(hop) = h2
                    .port_hopping
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let ok = hop.split(',').all(|part| {
                        let p = part.trim();
                        if let Some((a, b)) = p.split_once('-') {
                            matches!(
                                (a.trim().parse::<u16>(), b.trim().parse::<u16>()),
                                (Ok(lo), Ok(hi)) if lo > 0 && hi >= lo
                            )
                        } else {
                            matches!(p.parse::<u16>(), Ok(v) if v > 0)
                        }
                    });
                    if !ok {
                        errors.push(ValidationError {
                            path: format!("{prefix}.port_hopping"),
                            code: ValidationCode::InvalidObfuscation,
                            message: "Hysteria2 port_hopping must be comma-separated ports or lo-hi ranges"
                                .to_string(),
                        });
                    }
                }
            }
            NodeKind::Warp(w) => {
                if w.endpoint_host.trim().is_empty() || w.endpoint_port == 0 {
                    errors.push(ValidationError {
                        path: prefix.clone(),
                        code: ValidationCode::InvalidAddress,
                        message: "WARP node requires non-empty endpoint_host and endpoint_port > 0"
                            .to_string(),
                    });
                }
                let max_mtu = if w.mode == crate::config::WarpMode::WireGuardAwg {
                    profile.mtu.tun_mtu.min(1500)
                } else {
                    1500
                };
                if w.mtu < 1280 || w.mtu > max_mtu {
                    errors.push(ValidationError {
                        path: format!("{prefix}.mtu"),
                        code: ValidationCode::InvalidMtu,
                        message: format!("WARP MTU must be between 1280 and {max_mtu}"),
                    });
                }
                if w.mode == crate::config::WarpMode::WireGuardAwg {
                    if w.private_key_ref
                        .as_deref()
                        .is_none_or(|s| s.trim().is_empty())
                    {
                        errors.push(ValidationError {
                            path: format!("{prefix}.private_key_ref"),
                            code: ValidationCode::EmptyIdentifier,
                            message: "WARP WireGuard/AWG mode requires private_key_ref".to_string(),
                        });
                    }
                    match w
                        .peer_public_key_b64
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(|s| base64::engine::general_purpose::STANDARD.decode(s))
                    {
                        Some(Ok(bytes)) if bytes.len() == 32 => {}
                        _ => errors.push(ValidationError {
                            path: format!("{prefix}.peer_public_key_b64"),
                            code: ValidationCode::InvalidKeyFormat,
                            message: "WARP peer public key must be 32-byte base64".to_string(),
                        }),
                    }
                } else if let Some(ref pk) = w.peer_public_key_b64 {
                    let trimmed = pk.trim();
                    if !trimmed.is_empty()
                        && !matches!(
                            base64::engine::general_purpose::STANDARD.decode(trimmed),
                            Ok(bytes) if bytes.len() == 32
                        )
                    {
                        errors.push(ValidationError {
                            path: format!("{prefix}.peer_public_key_b64"),
                            code: ValidationCode::InvalidKeyFormat,
                            message: "WARP peer public key must be 32-byte base64".to_string(),
                        });
                    }
                }
                if w.mode == crate::config::WarpMode::WireGuardAwg
                    && w.local_ipv4.is_none()
                    && w.local_ipv6.is_none()
                {
                    errors.push(ValidationError {
                        path: format!("{prefix}.local_ip"),
                        code: ValidationCode::InvalidAddress,
                        message: "WARP WireGuard/AWG requires at least one local tunnel IP"
                            .to_string(),
                    });
                }
                if let Some(ref ip4) = w.local_ipv4 {
                    if !is_valid_ipv4_or_cidr(ip4) {
                        errors.push(ValidationError {
                            path: format!("{prefix}.local_ipv4"),
                            code: ValidationCode::InvalidAddress,
                            message: format!("Invalid WARP local_ipv4 '{ip4}'"),
                        });
                    }
                }
                if let Some(ref ip6) = w.local_ipv6 {
                    if !is_valid_ipv6_or_cidr(ip6) {
                        errors.push(ValidationError {
                            path: format!("{prefix}.local_ipv6"),
                            code: ValidationCode::InvalidAddress,
                            message: format!("Invalid WARP local_ipv6 '{ip6}'"),
                        });
                    }
                }
                if let Some(ref cid) = w.chain_node_id {
                    let cid_t = cid.trim();
                    if cid_t == node.id || !profile.nodes.iter().any(|other| other.id == cid_t) {
                        errors.push(ValidationError {
                            path: format!("{prefix}.chain_node_id"),
                            code: ValidationCode::MissingNodeReference,
                            message: format!(
                                "WARP chain_node_id '{cid_t}' must reference another existing node"
                            ),
                        });
                    }
                }
                if let Some(obf) = &w.obfuscation {
                    validate_awg_config(obf, &format!("{prefix}.obfuscation"), &mut errors);
                }
            }
            NodeKind::TrustTunnel(tt) => {
                if tt.host.trim().is_empty() || tt.port == 0 || has_header_unsafe_chars(&tt.host) {
                    errors.push(ValidationError {
                        path: prefix.clone(),
                        code: ValidationCode::InvalidAddress,
                        message: "TrustTunnel node requires non-empty host and port > 0"
                            .to_string(),
                    });
                }
                if has_header_unsafe_chars(&tt.sni) {
                    errors.push(ValidationError {
                        path: format!("{prefix}.sni"),
                        code: ValidationCode::InvalidAddress,
                        message:
                            "TrustTunnel sni must not contain whitespace or control characters"
                                .to_string(),
                    });
                }
                if let Some(ref u) = tt.username {
                    if has_control_chars(u) {
                        errors.push(ValidationError {
                            path: format!("{prefix}.username"),
                            code: ValidationCode::InvalidAddress,
                            message: "TrustTunnel username must not contain control characters"
                                .to_string(),
                        });
                    }
                }
            }
            NodeKind::AnyTls(at) => {
                if at.host.trim().is_empty() || at.port == 0 || has_header_unsafe_chars(&at.host) {
                    errors.push(ValidationError {
                        path: prefix.clone(),
                        code: ValidationCode::InvalidAddress,
                        message: "AnyTLS node requires non-empty host and port > 0".to_string(),
                    });
                }
                if has_header_unsafe_chars(&at.sni) {
                    errors.push(ValidationError {
                        path: format!("{prefix}.sni"),
                        code: ValidationCode::InvalidAddress,
                        message: "AnyTLS sni must not contain whitespace or control characters"
                            .to_string(),
                    });
                }
                if at.password_ref.trim().is_empty() {
                    errors.push(ValidationError {
                        path: format!("{prefix}.password_ref"),
                        code: ValidationCode::EmptyIdentifier,
                        message: "AnyTLS requires password_ref".to_string(),
                    });
                }
            }
            NodeKind::TurnRelay(tr) => {
                if tr.host.trim().is_empty() || tr.port == 0 || has_header_unsafe_chars(&tr.host) {
                    errors.push(ValidationError {
                        path: prefix.clone(),
                        code: ValidationCode::InvalidAddress,
                        message: "TURN relay requires non-empty host and port > 0".to_string(),
                    });
                }
                if has_header_unsafe_chars(&tr.sni) {
                    errors.push(ValidationError {
                        path: format!("{prefix}.sni"),
                        code: ValidationCode::InvalidAddress,
                        message: "TURN relay sni must not contain whitespace or control characters"
                            .to_string(),
                    });
                }
                if tr.username.trim().is_empty()
                    || tr.password_ref.trim().is_empty()
                    || has_control_chars(&tr.username)
                {
                    errors.push(ValidationError {
                        path: format!("{prefix}.username"),
                        code: ValidationCode::EmptyIdentifier,
                        message: "TURN relay requires username and password_ref".to_string(),
                    });
                }
                let peer_trimmed = tr.peer_addr.trim();
                let peer_ok = if has_control_chars(&tr.peer_addr) {
                    false
                } else if let Ok(sa) = peer_trimmed.parse::<std::net::SocketAddr>() {
                    sa.port() > 0 && !crate::net::is_private_or_lan_ip(sa.ip())
                } else if is_valid_host_port(peer_trimmed) {
                    let host_part = peer_trimmed
                        .strip_prefix('[')
                        .and_then(|s| s.split_once(']').map(|(h, _)| h))
                        .or_else(|| peer_trimmed.rsplit_once(':').map(|(h, _)| h))
                        .unwrap_or("");
                    !is_non_canonical_ipv4_or_private_literal(host_part)
                        && host_part
                            .parse::<IpAddr>()
                            .map(|ip| !crate::net::is_private_or_lan_ip(ip))
                            .unwrap_or(true)
                } else {
                    false
                };
                if !peer_ok {
                    errors.push(ValidationError {
                        path: format!("{prefix}.peer_addr"),
                        code: ValidationCode::InvalidAddress,
                        message:
                            "TURN relay peer_addr must be a valid non-private host:port or IP:port"
                                .to_string(),
                    });
                }
            }
            NodeKind::WebRtcSfu(sfu) => {
                if !is_valid_wss_relay_url(&sfu.signaling_url) {
                    errors.push(ValidationError {
                        path: format!("{prefix}.signaling_url"),
                        code: ValidationCode::InvalidAddress,
                        message: "WebRTC SFU signaling_url must be a valid wss:// or https:// URL"
                            .to_string(),
                    });
                }
                if let Some(ref pk) = sfu.peer_pubkey_hex {
                    if !is_hex_len(pk.trim(), 64) {
                        errors.push(ValidationError {
                            path: format!("{prefix}.peer_pubkey_hex"),
                            code: ValidationCode::InvalidKeyFormat,
                            message:
                                "WebRTC SFU peer_pubkey_hex must be 64 hex chars (32-byte X25519)"
                                    .to_string(),
                        });
                    }
                }
                if let Some(ref sni) = sfu.sni_override {
                    if has_header_unsafe_chars(sni) {
                        errors.push(ValidationError {
                            path: format!("{prefix}.sni_override"),
                            code: ValidationCode::InvalidAddress,
                            message:
                                "WebRTC SFU sni_override must not contain whitespace or control characters"
                                    .to_string(),
                        });
                    }
                }
            }
            NodeKind::XhttpRelay(xr) => {
                if let Some(ref sni) = xr.sni_override {
                    if has_header_unsafe_chars(sni) {
                        errors.push(ValidationError {
                            path: format!("{prefix}.sni_override"),
                            code: ValidationCode::InvalidAddress,
                            message:
                                "XHTTP relay sni_override must not contain whitespace or control characters"
                                    .to_string(),
                        });
                    }
                }
                if !is_valid_https_url(&xr.url) {
                    errors.push(ValidationError {
                        path: format!("{prefix}.url"),
                        code: ValidationCode::InvalidAddress,
                        message: "XHTTP relay URL must be a valid https:// URL".to_string(),
                    });
                }
                for (bidx, burl) in xr.backup_urls.iter().enumerate() {
                    if !is_valid_https_url(burl) {
                        errors.push(ValidationError {
                            path: format!("{prefix}.backup_urls[{bidx}]"),
                            code: ValidationCode::InvalidAddress,
                            message: "XHTTP backup_url must be a valid https:// URL".to_string(),
                        });
                    }
                }
                if let Some(dl) = xr
                    .download_url
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    if !is_valid_https_url(dl) {
                        errors.push(ValidationError {
                            path: format!("{prefix}.download_url"),
                            code: ValidationCode::InvalidAddress,
                            message: "XHTTP download_url must be a valid https:// URL".to_string(),
                        });
                    }
                }
                if !(1024..=65_536).contains(&xr.max_packet_up_bytes) {
                    errors.push(ValidationError {
                        path: format!("{prefix}.max_packet_up_bytes"),
                        code: ValidationCode::InvalidAddress,
                        message: "XHTTP max_packet_up_bytes must be between 1024 and 65536"
                            .to_string(),
                    });
                }
                if !(1..=8).contains(&xr.xmux_max_connections) {
                    errors.push(ValidationError {
                        path: format!("{prefix}.xmux_max_connections"),
                        code: ValidationCode::InvalidAddress,
                        message: "XHTTP xmux_max_connections must be between 1 and 8".to_string(),
                    });
                }
                if !(10..=10_000).contains(&xr.xmux_max_requests) {
                    errors.push(ValidationError {
                        path: format!("{prefix}.xmux_max_requests"),
                        code: ValidationCode::InvalidAddress,
                        message: "XHTTP xmux_max_requests must be between 10 and 10000".to_string(),
                    });
                }
            }
            NodeKind::XdriveRelay(xd) => {
                if !is_valid_xdrive_template_url(&xd.put_url_template) {
                    errors.push(ValidationError {
                        path: format!("{prefix}.put_url_template"),
                        code: ValidationCode::InvalidAddress,
                        message:
                            "XDRIVE put_url_template must be an https:// URL containing {slot}"
                                .to_string(),
                    });
                }
                if !is_valid_xdrive_template_url(&xd.get_url_template) {
                    errors.push(ValidationError {
                        path: format!("{prefix}.get_url_template"),
                        code: ValidationCode::InvalidAddress,
                        message:
                            "XDRIVE get_url_template must be an https:// URL containing {slot}"
                                .to_string(),
                    });
                }
                if let Some(del) = xd
                    .delete_url_template
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    if !is_valid_xdrive_template_url(del) {
                        errors.push(ValidationError {
                            path: format!("{prefix}.delete_url_template"),
                            code: ValidationCode::InvalidAddress,
                            message:
                                "XDRIVE delete_url_template must be an https:// URL containing {slot}"
                                    .to_string(),
                        });
                    }
                }
                if !(2..=32).contains(&xd.slot_count) {
                    errors.push(ValidationError {
                        path: format!("{prefix}.slot_count"),
                        code: ValidationCode::InvalidAddress,
                        message: "XDRIVE slot_count must be between 2 and 32".to_string(),
                    });
                }
                if !(1024..=32_768).contains(&xd.max_chunk_bytes) {
                    errors.push(ValidationError {
                        path: format!("{prefix}.max_chunk_bytes"),
                        code: ValidationCode::InvalidAddress,
                        message: "XDRIVE max_chunk_bytes must be between 1024 and 32768"
                            .to_string(),
                    });
                }
                if !(50..=5000).contains(&xd.poll_interval_ms) {
                    errors.push(ValidationError {
                        path: format!("{prefix}.poll_interval_ms"),
                        code: ValidationCode::InvalidAddress,
                        message: "XDRIVE poll_interval_ms must be between 50 and 5000".to_string(),
                    });
                }
                if let Some(ref pk) = xd.server_pubkey_hex {
                    if !is_hex_len(pk.trim(), 64) {
                        errors.push(ValidationError {
                            path: format!("{prefix}.server_pubkey_hex"),
                            code: ValidationCode::InvalidKeyFormat,
                            message:
                                "XDRIVE server_pubkey_hex must be 64 hex chars (32-byte X25519)"
                                    .to_string(),
                        });
                    }
                }
                if let Some(ref sni) = xd.sni_override {
                    if has_header_unsafe_chars(sni) {
                        errors.push(ValidationError {
                            path: format!("{prefix}.sni_override"),
                            code: ValidationCode::InvalidAddress,
                            message:
                                "XDRIVE sni_override contains invalid control/whitespace chars"
                                    .to_string(),
                        });
                    }
                }
                if xd.storage_mode == crate::config::XdriveStorageMode::S3SigV4 {
                    if xd
                        .s3_region
                        .as_deref()
                        .is_none_or(|s| s.trim().is_empty() || has_header_unsafe_chars(s))
                    {
                        errors.push(ValidationError {
                            path: format!("{prefix}.s3_region"),
                            code: ValidationCode::EmptyIdentifier,
                            message: "XDRIVE S3 SigV4 requires valid s3_region".to_string(),
                        });
                    }
                    if xd
                        .s3_access_key_id
                        .as_deref()
                        .is_none_or(|s| s.trim().is_empty() || has_header_unsafe_chars(s))
                    {
                        errors.push(ValidationError {
                            path: format!("{prefix}.s3_access_key_id"),
                            code: ValidationCode::EmptyIdentifier,
                            message: "XDRIVE S3 SigV4 requires valid s3_access_key_id".to_string(),
                        });
                    }
                    if xd
                        .s3_secret_key_ref
                        .as_deref()
                        .is_none_or(|s| s.trim().is_empty())
                    {
                        errors.push(ValidationError {
                            path: format!("{prefix}.s3_secret_key_ref"),
                            code: ValidationCode::EmptyIdentifier,
                            message: "XDRIVE S3 SigV4 requires s3_secret_key_ref".to_string(),
                        });
                    }
                }
            }
            NodeKind::WasmTransport(wt) => {
                let upstream_ok = match wt.abi_mode {
                    crate::config::WasmAbiMode::WaterV1 => is_valid_water_v1_url(&wt.upstream_url),
                    crate::config::WasmAbiMode::ByteFilter => {
                        is_valid_wss_relay_url(&wt.upstream_url)
                    }
                };
                if !upstream_ok {
                    errors.push(ValidationError {
                        path: format!("{prefix}.upstream_url"),
                        code: ValidationCode::InvalidAddress,
                        message: match wt.abi_mode {
                            crate::config::WasmAbiMode::WaterV1 => {
                                "WASM WaterV1 upstream_url must be a valid non-private tcp://, wss://, or https:// URL"
                                    .to_string()
                            }
                            crate::config::WasmAbiMode::ByteFilter => {
                                "WASM upstream_url must be a valid wss:// or https:// URL"
                                    .to_string()
                            }
                        },
                    });
                }
                if wt.module_base64.trim().is_empty()
                    || wt.module_base64.len() > (crate::config::MAX_WASM_MODULE_BYTES * 4) / 3 + 16
                {
                    errors.push(ValidationError {
                        path: format!("{prefix}.module_base64"),
                        code: ValidationCode::InvalidObfuscation,
                        message: "WASM module_base64 must be non-empty and <= 2 MiB decoded"
                            .to_string(),
                    });
                }
                if !is_hex_len(wt.signature_hex.trim(), 128) {
                    errors.push(ValidationError {
                        path: format!("{prefix}.signature_hex"),
                        code: ValidationCode::InvalidObfuscation,
                        message: "WASM signature_hex must be 128 hex chars (64-byte Ed25519)"
                            .to_string(),
                    });
                }
                if wt.trusted_signer_pubkeys_hex.is_empty()
                    || !wt
                        .trusted_signer_pubkeys_hex
                        .iter()
                        .all(|k| is_hex_len(k.trim(), 64))
                {
                    errors.push(ValidationError {
                        path: format!("{prefix}.trusted_signer_pubkeys_hex"),
                        code: ValidationCode::InvalidObfuscation,
                        message: "At least one pinned 64-hex Ed25519 signer public key is required"
                            .to_string(),
                    });
                }
                if let Some(ref sni) = wt.sni_override {
                    if has_header_unsafe_chars(sni) {
                        errors.push(ValidationError {
                            path: format!("{prefix}.sni_override"),
                            code: ValidationCode::InvalidAddress,
                            message: "WASM sni_override contains invalid control/whitespace chars"
                                .to_string(),
                        });
                    }
                }
                if !(65_536..=16_777_216).contains(&wt.max_memory_bytes) {
                    errors.push(ValidationError {
                        path: format!("{prefix}.max_memory_bytes"),
                        code: ValidationCode::InvalidObfuscation,
                        message: "WASM max_memory_bytes must be between 65536 and 16777216"
                            .to_string(),
                    });
                }
                if !(10_000..=50_000_000).contains(&wt.fuel_per_call) {
                    errors.push(ValidationError {
                        path: format!("{prefix}.fuel_per_call"),
                        code: ValidationCode::InvalidObfuscation,
                        message: "WASM fuel_per_call must be between 10000 and 50000000"
                            .to_string(),
                    });
                }
            }
            NodeKind::ProxyPool(pp) => {
                if !is_valid_https_url(&pp.source_url) {
                    errors.push(ValidationError {
                        path: format!("{prefix}.source_url"),
                        code: ValidationCode::InvalidAddress,
                        message: "ProxyPool source_url must be a valid https:// URL".to_string(),
                    });
                }
                if let Some(wu) = pp
                    .worker_url
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    if !is_valid_wss_relay_url(wu) {
                        errors.push(ValidationError {
                            path: format!("{prefix}.worker_url"),
                            code: ValidationCode::InvalidAddress,
                            message: "ProxyPool worker_url must be a valid wss:// or https:// URL"
                                .to_string(),
                        });
                    }
                } else if !matches!(
                    pp.pool_kind,
                    crate::config::ProxyPoolKind::HttpProxyList
                        | crate::config::ProxyPoolKind::SubscriptionUriList
                ) {
                    errors.push(ValidationError {
                        path: format!("{prefix}.worker_url"),
                        code: ValidationCode::InvalidAddress,
                        message:
                            "ProxyPool ProxyIp/EdgeTunnel requires a wss:// or https:// worker_url"
                                .to_string(),
                    });
                }
                if !(1..=512).contains(&pp.max_entries) {
                    errors.push(ValidationError {
                        path: format!("{prefix}.max_entries"),
                        code: ValidationCode::InvalidAddress,
                        message: "ProxyPool max_entries must be between 1 and 512".to_string(),
                    });
                }
                if !(60..=86_400).contains(&pp.refresh_interval_secs) {
                    errors.push(ValidationError {
                        path: format!("{prefix}.refresh_interval_secs"),
                        code: ValidationCode::InvalidAddress,
                        message: "ProxyPool refresh_interval_secs must be between 60 and 86400"
                            .to_string(),
                    });
                }
                if let Some(ref sni) = pp.sni_override {
                    if has_header_unsafe_chars(sni) {
                        errors.push(ValidationError {
                            path: format!("{prefix}.sni_override"),
                            code: ValidationCode::InvalidAddress,
                            message:
                                "ProxyPool sni_override must not contain whitespace or control characters"
                                    .to_string(),
                        });
                    }
                }
            }
            NodeKind::DnsTunnel(dt) => {
                if !is_valid_dns_zone(&dt.domain) {
                    errors.push(ValidationError {
                        path: format!("{prefix}.domain"),
                        code: ValidationCode::InvalidAddress,
                        message: "DnsTunnel domain must be a valid authoritative DNS zone"
                            .to_string(),
                    });
                }
                let resolver_ok = match dt.transport {
                    crate::config::DnsTunnelTransport::Doh => is_valid_https_url(&dt.resolver),
                    crate::config::DnsTunnelTransport::Dot
                    | crate::config::DnsTunnelTransport::Udp
                    | crate::config::DnsTunnelTransport::Tcp => is_valid_host_port(&dt.resolver),
                };
                if !resolver_ok {
                    errors.push(ValidationError {
                        path: format!("{prefix}.resolver"),
                        code: ValidationCode::InvalidAddress,
                        message: "DnsTunnel resolver must be an https:// DoH URL or host:port"
                            .to_string(),
                    });
                }
                for (r_idx, res) in dt.resolvers.iter().enumerate() {
                    let ok = match dt.transport {
                        crate::config::DnsTunnelTransport::Doh => is_valid_https_url(res),
                        crate::config::DnsTunnelTransport::Dot
                        | crate::config::DnsTunnelTransport::Udp
                        | crate::config::DnsTunnelTransport::Tcp => is_valid_host_port(res),
                    };
                    if !ok {
                        errors.push(ValidationError {
                            path: format!("{prefix}.resolvers[{r_idx}]"),
                            code: ValidationCode::InvalidAddress,
                            message:
                                "DnsTunnel resolver entry must be an https:// DoH URL or host:port"
                                    .to_string(),
                        });
                    }
                }
                if !is_hex_len(dt.server_pubkey_hex.trim(), 64) {
                    errors.push(ValidationError {
                        path: format!("{prefix}.server_pubkey_hex"),
                        code: ValidationCode::InvalidObfuscation,
                        message:
                            "DnsTunnel server_pubkey_hex must be 64 hex chars (32-byte X25519)"
                                .to_string(),
                    });
                }
                if !(16..=63).contains(&dt.max_label_bytes) {
                    errors.push(ValidationError {
                        path: format!("{prefix}.max_label_bytes"),
                        code: ValidationCode::InvalidObfuscation,
                        message: "DnsTunnel max_label_bytes must be between 16 and 63".to_string(),
                    });
                }
                if !(64..=253).contains(&dt.max_qname_bytes) {
                    errors.push(ValidationError {
                        path: format!("{prefix}.max_qname_bytes"),
                        code: ValidationCode::InvalidObfuscation,
                        message: "DnsTunnel max_qname_bytes must be between 64 and 253".to_string(),
                    });
                }
                if !(50..=5000).contains(&dt.poll_interval_ms) {
                    errors.push(ValidationError {
                        path: format!("{prefix}.poll_interval_ms"),
                        code: ValidationCode::InvalidObfuscation,
                        message: "DnsTunnel poll_interval_ms must be between 50 and 5000"
                            .to_string(),
                    });
                }
            }
        }
    }

    let mut check_rule = |path: &str, rule: &crate::config::AppRule| {
        for node_id in &rule.allowed_nodes {
            if !seen_nodes.contains(node_id) {
                errors.push(ValidationError {
                    path: format!("{path}.allowed_nodes"),
                    code: ValidationCode::MissingNodeReference,
                    message: format!("Referenced node '{node_id}' does not exist"),
                });
            }
        }
        if matches!(rule.kind, AppRuleKind::MandatoryNode) && rule.allowed_nodes.is_empty() {
            errors.push(ValidationError {
                path: format!("{path}.allowed_nodes"),
                code: ValidationCode::NoTunnelForStrictRule,
                message: "MandatoryNode rule requires at least one allowed node".to_string(),
            });
        }
        if matches!(rule.kind, AppRuleKind::MandatoryTunnel) {
            let has_named_tunnel = rule.allowed_nodes.iter().any(|id| {
                profile
                    .nodes
                    .iter()
                    .any(|n| n.enabled && &n.id == id && n.kind.is_protected_tunnel())
            });
            let has_any_tunnel = profile
                .nodes
                .iter()
                .any(|n| n.enabled && n.kind.is_protected_tunnel());
            if !(has_named_tunnel || (rule.allowed_nodes.is_empty() && has_any_tunnel)) {
                errors.push(ValidationError {
                    path: path.to_string(),
                    code: ValidationCode::NoTunnelForStrictRule,
                    message: "MandatoryTunnel rule has no enabled protected tunnel node"
                        .to_string(),
                });
            }
        }
        if let Some(ref dns_override) = rule.dns_override {
            validate_dns_config(dns_override, &format!("{path}.dns_override"), &mut errors);
        }
    };

    check_rule("default_rule", &profile.default_rule);
    for (pkg, rule) in &profile.app_rules {
        check_rule(&format!("app_rules.{pkg}"), rule);
    }

    for (dp_idx, dp) in profile.domain_profiles.iter().enumerate() {
        let dp_prefix = format!("domain_profiles[{dp_idx}]");
        if dp.id.trim().is_empty() {
            errors.push(ValidationError {
                path: format!("{dp_prefix}.id"),
                code: ValidationCode::EmptyIdentifier,
                message: "Domain profile ID must not be empty".to_string(),
            });
        }
        for (r_idx, rule) in dp.rules.iter().enumerate() {
            let r_prefix = format!("{dp_prefix}.rules[{r_idx}]");
            if rule.id.trim().is_empty() {
                errors.push(ValidationError {
                    path: format!("{r_prefix}.id"),
                    code: ValidationCode::EmptyIdentifier,
                    message: "Domain rule ID must not be empty".to_string(),
                });
            }
            for cidr in &rule.cidrs {
                if cidr.parse::<IpNet>().is_err() {
                    errors.push(ValidationError {
                        path: format!("{r_prefix}.cidrs"),
                        code: ValidationCode::InvalidAddress,
                        message: format!("Invalid domain rule CIDR '{cidr}'"),
                    });
                }
            }
            if let DomainRouteAction::Node { node_id } = &rule.action {
                if !seen_nodes.contains(node_id) {
                    errors.push(ValidationError {
                        path: format!("{r_prefix}.action.node_id"),
                        code: ValidationCode::MissingNodeReference,
                        message: format!("Referenced node '{node_id}' does not exist"),
                    });
                }
            }
            match &rule.dns_policy {
                DomainDnsPolicy::CustomDoh { url, bootstrap_ips } => {
                    if !is_valid_https_url(url) {
                        errors.push(ValidationError {
                            path: format!("{r_prefix}.dns_policy.url"),
                            code: ValidationCode::InvalidAddress,
                            message: "Custom DoH URL must be a valid https:// URL".to_string(),
                        });
                    }
                    for ip in bootstrap_ips {
                        if ip.parse::<IpAddr>().is_err() {
                            errors.push(ValidationError {
                                path: format!("{r_prefix}.dns_policy.bootstrap_ips"),
                                code: ValidationCode::InvalidAddress,
                                message: format!("Invalid bootstrap IP '{ip}'"),
                            });
                        }
                    }
                }
                DomainDnsPolicy::CustomDot {
                    host,
                    port,
                    bootstrap_ips,
                } => {
                    if host.trim().is_empty() || *port == 0 || has_header_unsafe_chars(host) {
                        errors.push(ValidationError {
                            path: format!("{r_prefix}.dns_policy.host"),
                            code: ValidationCode::InvalidAddress,
                            message: "Custom DoT host and port must be set".to_string(),
                        });
                    }
                    for ip in bootstrap_ips {
                        if ip.parse::<IpAddr>().is_err() {
                            errors.push(ValidationError {
                                path: format!("{r_prefix}.dns_policy.bootstrap_ips"),
                                code: ValidationCode::InvalidAddress,
                                message: format!("Invalid bootstrap IP '{ip}'"),
                            });
                        }
                    }
                }
                _ => {}
            }
        }
    }

    for (sd_idx, sd) in profile.smart_dns_catalog.iter().enumerate() {
        let sd_prefix = format!("smart_dns_catalog[{sd_idx}]");
        if sd.id.trim().is_empty() {
            errors.push(ValidationError {
                path: format!("{sd_prefix}.id"),
                code: ValidationCode::EmptyIdentifier,
                message: "Smart DNS provider ID must not be empty".to_string(),
            });
        }
        if sd.host.trim().is_empty()
            || sd.port == 0
            || has_header_unsafe_chars(&sd.host)
            || is_non_canonical_ipv4_or_private_literal(sd.host.trim())
            || sd
                .host
                .trim()
                .parse::<IpAddr>()
                .is_ok_and(crate::net::is_private_or_lan_ip)
        {
            errors.push(ValidationError {
                path: format!("{sd_prefix}.host"),
                code: ValidationCode::InvalidAddress,
                message: "Smart DNS host must be a non-private hostname/IP and port > 0"
                    .to_string(),
            });
        }
        if has_header_unsafe_chars(&sd.path) {
            errors.push(ValidationError {
                path: format!("{sd_prefix}.path"),
                code: ValidationCode::InvalidAddress,
                message: "Smart DNS path must not contain whitespace or control characters"
                    .to_string(),
            });
        }
        for ip in &sd.bootstrap_ips {
            if ip.parse::<IpAddr>().is_err() {
                errors.push(ValidationError {
                    path: format!("{sd_prefix}.bootstrap_ips"),
                    code: ValidationCode::InvalidAddress,
                    message: format!("Invalid Smart DNS bootstrap IP '{ip}'"),
                });
            }
        }
    }

    if profile.kill_switch == KillSwitchMode::Strict && !has_enabled_protected_tunnel {
        let has_any_external = profile
            .nodes
            .iter()
            .any(|n| n.enabled && n.kind.is_external_node());
        if !has_any_external {
            errors.push(ValidationError {
                path: "kill_switch".to_string(),
                code: ValidationCode::NoTunnelForStrictRule,
                message: "Strict Kill Switch requires at least one enabled external tunnel/proxy"
                    .to_string(),
            });
        }
    }

    validate_dns_config(&profile.dns, "dns", &mut errors);

    ValidationReport {
        valid: errors.is_empty(),
        errors,
    }
}

fn validate_dns_config(dns: &DnsConfig, prefix: &str, errors: &mut Vec<ValidationError>) {
    match dns {
        DnsConfig::PlainUdp { servers } => {
            if servers.is_empty() {
                errors.push(ValidationError {
                    path: format!("{prefix}.servers"),
                    code: ValidationCode::EmptyDnsServers,
                    message: "Plain UDP DNS requires at least one resolver IP".to_string(),
                });
            }
            for s in servers {
                if s.parse::<IpAddr>().is_err() {
                    errors.push(ValidationError {
                        path: format!("{prefix}.servers"),
                        code: ValidationCode::InvalidAddress,
                        message: format!("Invalid DNS IP '{s}'"),
                    });
                }
            }
        }
        DnsConfig::DoH {
            url,
            bootstrap_ips,
            backup_doh,
            ..
        } => {
            if !is_valid_https_url(url) {
                errors.push(ValidationError {
                    path: format!("{prefix}.url"),
                    code: ValidationCode::InvalidAddress,
                    message: "DoH URL must be a valid https:// URL".to_string(),
                });
            }
            for ip in bootstrap_ips {
                if ip.parse::<IpAddr>().is_err() {
                    errors.push(ValidationError {
                        path: format!("{prefix}.bootstrap_ips"),
                        code: ValidationCode::InvalidAddress,
                        message: format!("Invalid bootstrap IP '{ip}'"),
                    });
                }
            }
            for (idx, ep) in backup_doh.iter().enumerate() {
                if !is_valid_https_url(&ep.url) {
                    errors.push(ValidationError {
                        path: format!("{prefix}.backup_doh[{idx}].url"),
                        code: ValidationCode::InvalidAddress,
                        message: "Backup DoH URL must be a valid https:// URL".to_string(),
                    });
                }
                for ip in &ep.bootstrap_ips {
                    if ip.parse::<IpAddr>().is_err() {
                        errors.push(ValidationError {
                            path: format!("{prefix}.backup_doh[{idx}].bootstrap_ips"),
                            code: ValidationCode::InvalidAddress,
                            message: format!("Invalid backup bootstrap IP '{ip}'"),
                        });
                    }
                }
            }
        }
        DnsConfig::DoT {
            host,
            port,
            bootstrap_ips,
            backup_doh,
            ..
        } => {
            if host.trim().is_empty() || *port == 0 || has_header_unsafe_chars(host) {
                errors.push(ValidationError {
                    path: format!("{prefix}.host"),
                    code: ValidationCode::InvalidAddress,
                    message: "DoT host and port must be set".to_string(),
                });
            }
            for ip in bootstrap_ips {
                if ip.parse::<IpAddr>().is_err() {
                    errors.push(ValidationError {
                        path: format!("{prefix}.bootstrap_ips"),
                        code: ValidationCode::InvalidAddress,
                        message: format!("Invalid bootstrap IP '{ip}'"),
                    });
                }
            }
            for (idx, ep) in backup_doh.iter().enumerate() {
                if !is_valid_https_url(&ep.url) {
                    errors.push(ValidationError {
                        path: format!("{prefix}.backup_doh[{idx}].url"),
                        code: ValidationCode::InvalidAddress,
                        message: "Backup DoH URL must be a valid https:// URL".to_string(),
                    });
                }
                for ip in &ep.bootstrap_ips {
                    if ip.parse::<IpAddr>().is_err() {
                        errors.push(ValidationError {
                            path: format!("{prefix}.backup_doh[{idx}].bootstrap_ips"),
                            code: ValidationCode::InvalidAddress,
                            message: format!("Invalid backup bootstrap IP '{ip}'"),
                        });
                    }
                }
            }
        }
        DnsConfig::SystemTunnel => {}
    }
}

fn validate_awg_config(
    awg: &crate::config::AmneziaWgConfig,
    path: &str,
    errors: &mut Vec<ValidationError>,
) {
    if awg.jc > 128 {
        errors.push(ValidationError {
            path: format!("{path}.jc"),
            code: ValidationCode::InvalidObfuscation,
            message: "AmneziaWG Jc must be between 0 and 128".to_string(),
        });
    }
    if awg.jmax > 1280 || awg.jmin > awg.jmax {
        errors.push(ValidationError {
            path: format!("{path}.jmin"),
            code: ValidationCode::InvalidObfuscation,
            message: "AmneziaWG Jmin/Jmax must satisfy 0 <= Jmin <= Jmax <= 1280".to_string(),
        });
    }
    if awg.jc > 0 && awg.jmax == 0 {
        errors.push(ValidationError {
            path: format!("{path}.jmax"),
            code: ValidationCode::InvalidObfuscation,
            message: "AmneziaWG Jmax must be >= 1 when Jc > 0".to_string(),
        });
    }
    if awg.s1 > 1132 {
        errors.push(ValidationError {
            path: format!("{path}.s1"),
            code: ValidationCode::InvalidObfuscation,
            message: "AmneziaWG S1 must be between 0 and 1132".to_string(),
        });
    }
    if awg.s2 > 1188 {
        errors.push(ValidationError {
            path: format!("{path}.s2"),
            code: ValidationCode::InvalidObfuscation,
            message: "AmneziaWG S2 must be between 0 and 1188".to_string(),
        });
    }
    if awg.s3 > 1188 {
        errors.push(ValidationError {
            path: format!("{path}.s3"),
            code: ValidationCode::InvalidObfuscation,
            message: "AmneziaWG S3 must be between 0 and 1188".to_string(),
        });
    }
    if awg.s4 > 1188 {
        errors.push(ValidationError {
            path: format!("{path}.s4"),
            code: ValidationCode::InvalidObfuscation,
            message: "AmneziaWG S4 must be between 0 and 1188".to_string(),
        });
    }
    if awg.s1.saturating_add(56) == awg.s2 {
        errors.push(ValidationError {
            path: format!("{path}.s2"),
            code: ValidationCode::InvalidObfuscation,
            message: "AmneziaWG S1 + 56 must not equal S2 (handshake length collision)".to_string(),
        });
    }
    if awg.s3 > 0 && awg.s1.saturating_add(84) == awg.s3 {
        errors.push(ValidationError {
            path: format!("{path}.s3"),
            code: ValidationCode::InvalidObfuscation,
            message: "AmneziaWG S1 + 84 must not equal S3 (handshake/cookie length collision)"
                .to_string(),
        });
    }
    if awg.s3 > 0 && awg.s2.saturating_add(28) == awg.s3 {
        errors.push(ValidationError {
            path: format!("{path}.s3"),
            code: ValidationCode::InvalidObfuscation,
            message: "AmneziaWG S2 + 28 must not equal S3 (handshake/cookie length collision)"
                .to_string(),
        });
    }
    let ranges = [
        (awg.h1, awg.h1_max.unwrap_or(awg.h1)),
        (awg.h2, awg.h2_max.unwrap_or(awg.h2)),
        (awg.h3, awg.h3_max.unwrap_or(awg.h3)),
        (awg.h4, awg.h4_max.unwrap_or(awg.h4)),
    ];
    if ranges.iter().any(|&(lo, hi)| lo == 0 || hi < lo) {
        errors.push(ValidationError {
            path: format!("{path}.h1"),
            code: ValidationCode::InvalidObfuscation,
            message: "AmneziaWG H1–H4 values/ranges must be non-zero with max >= min".to_string(),
        });
    } else if has_overlapping_u32_ranges(&ranges) {
        errors.push(ValidationError {
            path: format!("{path}.h1"),
            code: ValidationCode::InvalidObfuscation,
            message: "AmneziaWG H1–H4 magic header ranges must not overlap".to_string(),
        });
    }
    for (idx, cps) in [
        (1usize, awg.i1.as_deref()),
        (2, awg.i2.as_deref()),
        (3, awg.i3.as_deref()),
        (4, awg.i4.as_deref()),
        (5, awg.i5.as_deref()),
    ] {
        if let Some(expr) = cps.map(str::trim).filter(|s| !s.is_empty()) {
            if !is_valid_awg_cps_expr(expr) {
                errors.push(ValidationError {
                    path: format!("{path}.i{idx}"),
                    code: ValidationCode::InvalidObfuscation,
                    message: format!("Invalid AmneziaWG CPS expression in I{idx}"),
                });
            }
        }
    }
}

fn has_control_chars(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn has_header_unsafe_chars(s: &str) -> bool {
    s.bytes()
        .any(|b| b.is_ascii_whitespace() || b < 0x20 || b == 0x7f)
}

fn is_valid_ipv4_or_cidr(raw: &str) -> bool {
    let t = raw.trim();
    if t.is_empty() || has_header_unsafe_chars(raw) {
        return false;
    }
    t.parse::<std::net::Ipv4Addr>().is_ok() || t.parse::<ipnet::Ipv4Net>().is_ok()
}

fn is_valid_ipv6_or_cidr(raw: &str) -> bool {
    let t = raw.trim();
    if t.is_empty() || has_header_unsafe_chars(raw) {
        return false;
    }
    t.parse::<std::net::Ipv6Addr>().is_ok() || t.parse::<ipnet::Ipv6Net>().is_ok()
}

fn is_non_canonical_ipv4_or_private_literal(raw_host: &str) -> bool {
    let h = raw_host.trim_end_matches('.').to_ascii_lowercase();
    if h == "localhost" || h.ends_with(".localhost") || h.ends_with(".local") {
        return true;
    }
    // Check shorthand/hex/octal IPv4 notations such as 127.1, 0177.0.0.1, 0x7f000001, 2130706433.
    let mut parts_ok = true;
    let mut octets: Vec<u64> = Vec::new();
    for part in h.split('.') {
        if part.is_empty() {
            parts_ok = false;
            break;
        }
        let parsed = if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X"))
        {
            u64::from_str_radix(hex, 16).ok()
        } else if part.len() > 1
            && part.starts_with('0')
            && part.bytes().all(|b| (b'0'..=b'7').contains(&b))
        {
            u64::from_str_radix(part, 8).ok()
        } else if part.bytes().all(|b| b.is_ascii_digit()) {
            part.parse::<u64>().ok()
        } else {
            None
        };
        match parsed {
            Some(v) => octets.push(v),
            None => {
                parts_ok = false;
                break;
            }
        }
    }
    if parts_ok && !octets.is_empty() && octets.len() <= 4 {
        let ipv4_val: Option<u32> = match octets.as_slice() {
            [a] if *a <= u32::MAX as u64 => Some(*a as u32),
            [a, b] if *a <= 0xff && *b <= 0xff_ffff => Some(((*a as u32) << 24) | (*b as u32)),
            [a, b, c] if *a <= 0xff && *b <= 0xff && *c <= 0xffff => {
                Some(((*a as u32) << 24) | ((*b as u32) << 16) | (*c as u32))
            }
            [a, b, c, d] if *a <= 0xff && *b <= 0xff && *c <= 0xff && *d <= 0xff => {
                Some(((*a as u32) << 24) | ((*b as u32) << 16) | ((*c as u32) << 8) | (*d as u32))
            }
            _ => None,
        };
        if let Some(v) = ipv4_val {
            let ip = IpAddr::V4(std::net::Ipv4Addr::from(v));
            let is_canonical = raw_host == ip.to_string();
            return !is_canonical || crate::net::is_private_or_lan_ip(ip);
        }
        return true;
    }
    false
}

fn is_hex_len(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn has_overlapping_u32_ranges(ranges: &[(u32, u32)]) -> bool {
    let mut sorted = ranges.to_vec();
    sorted.sort_unstable();
    sorted.windows(2).any(|w| w[1].0 <= w[0].1)
}

fn is_valid_awg_cps_expr(expr: &str) -> bool {
    let mut rest = expr.trim();
    if rest.is_empty() || rest.len() > 2048 {
        return false;
    }
    let mut saw_tag = false;
    let mut total_max_len: usize = 0;
    while !rest.is_empty() {
        let Some(after_lt) = rest.strip_prefix('<') else {
            return false;
        };
        let Some(gt) = after_lt.find('>') else {
            return false;
        };
        let tag = after_lt[..gt].trim();
        rest = after_lt[gt + 1..].trim_start();
        saw_tag = true;
        let parts: Vec<&str> = tag.split_whitespace().collect();
        match parts.as_slice() {
            ["t"] | ["c"] => {
                total_max_len = total_max_len.saturating_add(4);
            }
            ["b", hex_raw] => {
                let h = hex_raw
                    .strip_prefix("0x")
                    .or_else(|| hex_raw.strip_prefix("0X"))
                    .unwrap_or(hex_raw);
                if h.is_empty() || h.len() % 2 != 0 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return false;
                }
                total_max_len = total_max_len.saturating_add(h.len() / 2);
            }
            ["r", n_raw] | ["rc", n_raw] | ["rd", n_raw] => {
                let Ok(n) = n_raw.parse::<usize>() else {
                    return false;
                };
                if n == 0 || n > 1400 {
                    return false;
                }
                total_max_len = total_max_len.saturating_add(n);
            }
            _ => return false,
        }
        if total_max_len > 1400 {
            return false;
        }
    }
    saw_tag
}

fn is_valid_dns_zone(raw: &str) -> bool {
    let trimmed = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if trimmed.is_empty() || trimmed.len() > 180 || !trimmed.contains('.') {
        return false;
    }
    trimmed.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

fn is_valid_host_port(raw: &str) -> bool {
    if has_control_chars(raw) {
        return false;
    }
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.bytes().any(|b| b.is_ascii_whitespace())
        || trimmed.contains('@')
        || trimmed.contains('\\')
    {
        return false;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((ip, tail)) = rest.split_once(']') else {
            return false;
        };
        if ip.parse::<IpAddr>().is_err() {
            return false;
        }
        return tail
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .is_some_and(|p| p > 0);
    }
    let Some((host, port_str)) = trimmed.rsplit_once(':') else {
        return false;
    };
    !host.is_empty()
        && !host.contains(':')
        && (host.contains('.') || host.parse::<IpAddr>().is_ok())
        && port_str.parse::<u16>().is_ok_and(|p| p > 0)
}

fn is_valid_https_url(raw: &str) -> bool {
    if has_control_chars(raw) {
        return false;
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_whitespace()) {
        return false;
    }
    let Some(idx) = trimmed.find("://") else {
        return false;
    };
    if !trimmed[..idx].eq_ignore_ascii_case("https") {
        return false;
    }
    let authority = trimmed[idx + 3..]
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("");
    if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
        return false;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let Some(end_bracket) = rest.find(']') else {
            return false;
        };
        let ip_part = &rest[..end_bracket];
        if ip_part.parse::<IpAddr>().is_err() {
            return false;
        }
        let port_tail = &rest[end_bracket + 1..];
        if let Some(port_str) = port_tail.strip_prefix(':') {
            return port_str.parse::<u16>().is_ok_and(|p| p > 0);
        }
        return port_tail.is_empty();
    }
    if let Some((host, port_str)) = authority.rsplit_once(':') {
        !host.is_empty()
            && !host.contains(':')
            && (host.contains('.') || host.parse::<IpAddr>().is_ok())
            && port_str.parse::<u16>().is_ok_and(|p| p > 0)
    } else {
        !authority.contains(':') && (authority.contains('.') || authority.parse::<IpAddr>().is_ok())
    }
}

fn is_valid_xdrive_template_url(raw: &str) -> bool {
    let trimmed = raw.trim();
    if !trimmed.contains("{slot}") {
        return false;
    }
    let sample = trimmed
        .replace("{slot}", "0")
        .replace("{dir}", "up")
        .replace("{seq}", "0")
        .replace("{sid}", "0000000000000000");
    if sample.contains('{') || sample.contains('}') {
        return false;
    }
    is_valid_https_url(&sample)
}

fn is_valid_water_v1_url(raw: &str) -> bool {
    if has_control_chars(raw) {
        return false;
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || has_header_unsafe_chars(trimmed) {
        return false;
    }
    let Some(idx) = trimmed.find("://") else {
        return false;
    };
    let scheme = trimmed[..idx].to_ascii_lowercase();
    if !matches!(scheme.as_str(), "tcp" | "wss" | "https") {
        return false;
    }
    let authority = trimmed[idx + 3..]
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("");
    if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
        return false;
    }
    let host_part = if let Some(rest) = authority.strip_prefix('[') {
        let Some(end_bracket) = rest.find(']') else {
            return false;
        };
        let ip_part = &rest[..end_bracket];
        let Ok(ip) = ip_part.parse::<IpAddr>() else {
            return false;
        };
        if crate::net::is_private_or_lan_ip(ip) {
            return false;
        }
        let port_tail = &rest[end_bracket + 1..];
        if let Some(port_str) = port_tail.strip_prefix(':') {
            if !port_str.parse::<u16>().is_ok_and(|p| p > 0) {
                return false;
            }
        } else if !port_tail.is_empty() || scheme == "tcp" {
            return false;
        }
        ip_part
    } else if let Some((host, port_str)) = authority.rsplit_once(':') {
        if host.is_empty()
            || host.contains(':')
            || !(host.contains('.') || host.parse::<IpAddr>().is_ok())
            || !port_str.parse::<u16>().is_ok_and(|p| p > 0)
        {
            return false;
        }
        host
    } else {
        if scheme == "tcp"
            || authority.contains(':')
            || !(authority.contains('.') || authority.parse::<IpAddr>().is_ok())
        {
            return false;
        }
        authority
    };
    if let Ok(ip) = host_part.parse::<IpAddr>() {
        if crate::net::is_private_or_lan_ip(ip) {
            return false;
        }
    }
    !is_non_canonical_ipv4_or_private_literal(host_part)
}

fn is_valid_wss_relay_url(raw: &str) -> bool {
    if has_control_chars(raw) {
        return false;
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_whitespace()) {
        return false;
    }
    let Some(idx) = trimmed.find("://") else {
        return false;
    };
    let scheme = trimmed[..idx].to_ascii_lowercase();
    if !matches!(scheme.as_str(), "wss" | "https") {
        return false;
    }
    let authority = trimmed[idx + 3..]
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("");
    if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
        return false;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let Some(end_bracket) = rest.find(']') else {
            return false;
        };
        let ip_part = &rest[..end_bracket];
        if ip_part.parse::<IpAddr>().is_err() {
            return false;
        }
        let port_tail = &rest[end_bracket + 1..];
        if let Some(port_str) = port_tail.strip_prefix(':') {
            return port_str.parse::<u16>().is_ok_and(|p| p > 0);
        }
        return port_tail.is_empty();
    }
    if let Some((host, port_str)) = authority.rsplit_once(':') {
        !host.is_empty()
            && !host.contains(':')
            && (host.contains('.') || host.parse::<IpAddr>().is_ok())
            && port_str.parse::<u16>().is_ok_and(|p| p > 0)
    } else {
        !authority.contains(':') && (authority.contains('.') || authority.parse::<IpAddr>().is_ok())
    }
}

fn is_valid_telegram_ws_relay_url(raw: &str) -> bool {
    if has_control_chars(raw) {
        return false;
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_whitespace()) {
        return false;
    }
    let after_scheme = if let Some(idx) = trimmed.find("://") {
        let scheme = &trimmed[..idx];
        if !matches!(
            scheme.to_ascii_lowercase().as_str(),
            "wss" | "https" | "ws" | "http"
        ) {
            return false;
        }
        &trimmed[idx + 3..]
    } else {
        trimmed
    };
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
        return false;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let Some(end_bracket) = rest.find(']') else {
            return false;
        };
        let ip_part = &rest[..end_bracket];
        if ip_part.parse::<IpAddr>().is_err() {
            return false;
        }
        let port_tail = &rest[end_bracket + 1..];
        if let Some(port_str) = port_tail.strip_prefix(':') {
            return port_str.parse::<u16>().is_ok_and(|p| p > 0);
        }
        return port_tail.is_empty();
    }
    if let Some((host, port_str)) = authority.rsplit_once(':') {
        !host.is_empty()
            && !host.contains(':')
            && (host.contains('.') || host.parse::<IpAddr>().is_ok())
            && port_str.parse::<u16>().is_ok_and(|p| p > 0)
    } else {
        !authority.contains(':') && (authority.contains('.') || authority.parse::<IpAddr>().is_ok())
    }
}

fn is_valid_cf_proxy_domain(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 253
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_whitespace() || !(0x20..=0x7e).contains(&b))
        || trimmed.contains("://")
        || trimmed.contains('/')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.contains(':')
        || trimmed.contains('@')
    {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.parse::<IpAddr>().is_ok()
        || lower == "web.telegram.org"
        || lower.ends_with(".web.telegram.org")
    {
        return false;
    }
    let labels: Vec<&str> = lower.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    labels.iter().all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

#[cfg(test)]
mod tests {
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
}
