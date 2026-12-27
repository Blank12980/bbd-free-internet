use super::helpers::is_non_canonical_ipv4_or_private_literal;
use super::helpers::{
    has_control_chars, has_header_unsafe_chars, is_hex_len, is_valid_dns_zone, is_valid_host_port,
    is_valid_https_url, is_valid_water_v1_url, is_valid_wss_relay_url,
    is_valid_xdrive_template_url,
};
use super::{ValidationCode, ValidationError};
use crate::config::NodeKind;
use std::net::IpAddr;

pub(super) fn validate_extended_node(
    kind: &NodeKind,
    prefix: &str,
    is_trusted_signed_plugin: &impl Fn(&str) -> bool,
    errors: &mut Vec<ValidationError>,
) {
    match kind {
        NodeKind::TrustTunnel(tt) => {
            if tt.host.trim().is_empty() || tt.port == 0 || has_header_unsafe_chars(&tt.host) {
                errors.push(ValidationError {
                    path: prefix.to_string(),
                    code: ValidationCode::InvalidAddress,
                    message: "TrustTunnel node requires non-empty host and port > 0".to_string(),
                });
            }
            if has_header_unsafe_chars(&tt.sni) {
                errors.push(ValidationError {
                    path: format!("{prefix}.sni"),
                    code: ValidationCode::InvalidAddress,
                    message: "TrustTunnel sni must not contain whitespace or control characters"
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
                    path: prefix.to_string(),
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
                    path: prefix.to_string(),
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
                        message: "WebRTC SFU peer_pubkey_hex must be 64 hex chars (32-byte X25519)"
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
                    message: "XHTTP max_packet_up_bytes must be between 1024 and 65536".to_string(),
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
                    message: "XDRIVE put_url_template must be an https:// URL containing {slot}"
                        .to_string(),
                });
            }
            if !is_valid_xdrive_template_url(&xd.get_url_template) {
                errors.push(ValidationError {
                    path: format!("{prefix}.get_url_template"),
                    code: ValidationCode::InvalidAddress,
                    message: "XDRIVE get_url_template must be an https:// URL containing {slot}"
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
                    message: "XDRIVE max_chunk_bytes must be between 1024 and 32768".to_string(),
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
                        message: "XDRIVE server_pubkey_hex must be 64 hex chars (32-byte X25519)"
                            .to_string(),
                    });
                }
            }
            if let Some(ref sni) = xd.sni_override {
                if has_header_unsafe_chars(sni) {
                    errors.push(ValidationError {
                        path: format!("{prefix}.sni_override"),
                        code: ValidationCode::InvalidAddress,
                        message: "XDRIVE sni_override contains invalid control/whitespace chars"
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
                crate::config::WasmAbiMode::ByteFilter => is_valid_wss_relay_url(&wt.upstream_url),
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
                    message: "WASM max_memory_bytes must be between 65536 and 16777216".to_string(),
                });
            }
            if !(10_000..=50_000_000).contains(&wt.fuel_per_call) {
                errors.push(ValidationError {
                    path: format!("{prefix}.fuel_per_call"),
                    code: ValidationCode::InvalidObfuscation,
                    message: "WASM fuel_per_call must be between 10000 and 50000000".to_string(),
                });
            }
        }
        NodeKind::Plugin(pl) => {
            if !bootfi_plugin_api::validate_plugin_id(&pl.plugin_id) {
                errors.push(ValidationError {
                    path: format!("{prefix}.plugin_id"),
                    code: ValidationCode::EmptyIdentifier,
                    message: format!("Invalid plugin_id '{}'", pl.plugin_id),
                });
            }
            if pl.is_encrypted_tunnel && !is_trusted_signed_plugin(&pl.plugin_id) {
                errors.push(ValidationError {
                        path: format!("{prefix}.is_encrypted_tunnel"),
                        code: ValidationCode::NoTunnelForStrictRule,
                        message: format!(
                            "Plugin '{}' cannot claim is_encrypted_tunnel without a verified trusted signature",
                            pl.plugin_id
                        ),
                    });
            }
            if !pl.supports_tcp && !pl.supports_udp {
                errors.push(ValidationError {
                    path: format!("{prefix}.supports_tcp"),
                    code: ValidationCode::InvalidAddress,
                    message: "Plugin transport node must support TCP and/or UDP".to_string(),
                });
            }
            if let Err(e) = bootfi_plugin_api::validate_plugin_config_json(
                &pl.config_json,
                bootfi_plugin_api::MAX_PLUGIN_CONFIG_JSON_BYTES,
                8,
            ) {
                errors.push(ValidationError {
                    path: format!("{prefix}.config_json"),
                    code: ValidationCode::InvalidObfuscation,
                    message: e.to_string(),
                });
            }
            for (slot, ref_key) in &pl.secret_refs {
                if slot.trim().is_empty()
                    || has_header_unsafe_chars(slot)
                    || ref_key.trim().is_empty()
                    || has_header_unsafe_chars(ref_key)
                {
                    errors.push(ValidationError {
                        path: format!("{prefix}.secret_refs"),
                        code: ValidationCode::EmptyIdentifier,
                        message:
                            "Plugin secret_refs keys and references must be non-empty safe strings"
                                .to_string(),
                    });
                }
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
                    message: "DnsTunnel domain must be a valid authoritative DNS zone".to_string(),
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
                    message: "DnsTunnel server_pubkey_hex must be 64 hex chars (32-byte X25519)"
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
                    message: "DnsTunnel poll_interval_ms must be between 50 and 5000".to_string(),
                });
            }
        }
        _ => {}
    }
}
