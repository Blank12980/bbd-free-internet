use super::dns_awg::validate_awg_config;
use super::helpers::{
    has_control_chars, has_header_unsafe_chars, is_valid_cf_proxy_domain, is_valid_https_url,
    is_valid_ipv4_or_cidr, is_valid_ipv6_or_cidr, is_valid_telegram_ws_relay_url,
    is_valid_wss_relay_url,
};
use super::{ValidationCode, ValidationError};
use crate::config::{NodeKind, ProfileConfig};
use base64::Engine as _;
use ipnet::IpNet;
use std::net::IpAddr;

pub(super) fn validate_core_node(
    node_id: &str,
    kind: &NodeKind,
    prefix: &str,
    profile: &ProfileConfig,
    errors: &mut Vec<ValidationError>,
) {
    let tun_mtu = profile.mtu.tun_mtu;
    match kind {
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
                            message: "Telegram WS Relay URL must be a valid wss:// or https:// public host URL".to_string(),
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
            if wg.endpoint_host.trim().is_empty()
                || wg.endpoint_port == 0
                || has_header_unsafe_chars(&wg.endpoint_host)
            {
                errors.push(ValidationError {
                    path: format!("{prefix}.endpoint"),
                    code: ValidationCode::InvalidAddress,
                    message: "WireGuard endpoint host and port are required".to_string(),
                });
            }
            if !(1280..=tun_mtu).contains(&wg.mtu) {
                errors.push(ValidationError {
                    path: format!("{prefix}.mtu"),
                    code: ValidationCode::InvalidMtu,
                    message: "WireGuard node MTU must be between 1280 and tun_mtu".to_string(),
                });
            }
            match base64::engine::general_purpose::STANDARD.decode(wg.peer_public_key_b64.trim()) {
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
                validate_awg_config(awg, &format!("{prefix}.obfuscation"), errors);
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
                        message: "SOCKS5 username must not contain control characters".to_string(),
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
            if hsp.host.trim().is_empty() || hsp.port == 0 || has_header_unsafe_chars(&hsp.host) {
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
            if let Some(flow) = v.flow.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                errors.push(ValidationError {
                    path: format!("{prefix}.flow"),
                    code: ValidationCode::InvalidObfuscation,
                    message: format!("VLESS flow '{flow}' is not supported; leave flow empty"),
                });
            }
            if let Some(ref pbk) = v.reality_public_key_b64 {
                let trimmed = pbk.trim();
                let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(trimmed)
                    .or_else(|_| base64::engine::general_purpose::STANDARD.decode(trimmed))
                    .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(trimmed));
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
                        message: "REALITY short_id must be <= 16 even hex characters".to_string(),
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
                    path: prefix.to_string(),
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
                        message: "Hysteria2 pin_sha256_hex must be 64 hex characters".to_string(),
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
                        message:
                            "Hysteria2 port_hopping must be comma-separated ports or lo-hi ranges"
                                .to_string(),
                    });
                }
            }
        }
        NodeKind::Warp(w) => {
            if w.endpoint_host.trim().is_empty()
                || w.endpoint_port == 0
                || has_header_unsafe_chars(&w.endpoint_host)
            {
                errors.push(ValidationError {
                    path: prefix.to_string(),
                    code: ValidationCode::InvalidAddress,
                    message: "WARP node requires non-empty endpoint_host and endpoint_port > 0"
                        .to_string(),
                });
            }
            let max_mtu = if w.mode == crate::config::WarpMode::WireGuardAwg {
                tun_mtu.min(1500)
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
                    message: "WARP WireGuard/AWG requires at least one local tunnel IP".to_string(),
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
                if cid_t == node_id || !profile.nodes.iter().any(|other| other.id == cid_t) {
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
                validate_awg_config(obf, &format!("{prefix}.obfuscation"), errors);
            }
        }
        _ => {}
    }
}
