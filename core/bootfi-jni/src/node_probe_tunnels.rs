//! JNI boundary between Android Kotlin service (`org.bootfi.android.nativebridge.NativeEngine`)
//! and the Rust BootFI core. Every entry point is panic-shielded and multi-session safe.

use bootfi_model::{FailureClass, NodeConfig, NodeKind, SecretBundle};
use bootfi_transport::{
    probe_dns_tunnel, probe_proxy_pool_with_secrets, probe_wasm_transport, probe_wss_relay,
    probe_xdrive_relay_with_secrets, probe_xhttp_relay, SharedProtector, TlsClientProfile,
};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::runtime::*;

pub(super) async fn probe_tunnel_node_async(
    node: &NodeConfig,
    secrets: &SecretBundle,
    protector: SharedProtector,
    plugin_registry: Option<Arc<bootfi_plugin_host::PluginRegistry>>,
) -> ProbeNodeResponse {
    let timeout = Duration::from_secs(4);
    let started = Instant::now();
    let _probe_target_v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443);

    match &node.kind {
        NodeKind::WssRelay(wr) => {
            let token = wr
                .auth_token_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose());
            let tls = TlsClientProfile::default();
            match probe_wss_relay(wr, token, &tls, timeout, protector.as_ref()).await {
                Ok(rtt_ms) => ProbeNodeResponse {
                    ok: true,
                    rtt_ms: Some(rtt_ms),
                    tcp: true,
                    udp: false,
                    ipv4: true,
                    ipv6: wr.allow_ipv6,
                    encrypted: true,
                    remote_dns: true,
                    failure_class: None,
                    error: None,
                    service_checks: Vec::new(),
                },
                Err(e) => ProbeNodeResponse::err(true, Some(e.failure_class()), e.to_string()),
            }
        }
        NodeKind::XhttpRelay(xr) => {
            let token = xr
                .auth_token_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose());
            let tls = TlsClientProfile::default();
            match probe_xhttp_relay(xr, token, &tls, timeout, Arc::clone(&protector)).await {
                Ok(rtt_ms) => ProbeNodeResponse {
                    ok: true,
                    rtt_ms: Some(rtt_ms),
                    tcp: true,
                    udp: false,
                    ipv4: true,
                    ipv6: xr.allow_ipv6,
                    encrypted: true,
                    remote_dns: true,
                    failure_class: None,
                    error: None,
                    service_checks: Vec::new(),
                },
                Err(e) => ProbeNodeResponse::err(true, Some(e.failure_class()), e.to_string()),
            }
        }
        NodeKind::XdriveRelay(xd) => {
            let token = xd
                .auth_token_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose());
            let s3_secret = xd
                .s3_secret_key_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose());
            let tls = TlsClientProfile::default();
            match probe_xdrive_relay_with_secrets(
                xd,
                token,
                s3_secret,
                &tls,
                timeout,
                Arc::clone(&protector),
            )
            .await
            {
                Ok(rtt_ms) => ProbeNodeResponse {
                    ok: true,
                    rtt_ms: Some(rtt_ms),
                    tcp: true,
                    udp: false,
                    ipv4: true,
                    ipv6: xd.allow_ipv6,
                    encrypted: true,
                    remote_dns: true,
                    failure_class: None,
                    error: None,
                    service_checks: Vec::new(),
                },
                Err(e) => ProbeNodeResponse::err(true, Some(e.failure_class()), e.to_string()),
            }
        }
        NodeKind::WasmTransport(wt) => {
            let token = wt
                .auth_token_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose());
            let tls = TlsClientProfile::default();
            match probe_wasm_transport(wt, token, &tls, timeout, protector.as_ref()).await {
                Ok(rtt_ms) => ProbeNodeResponse {
                    ok: true,
                    rtt_ms: Some(rtt_ms),
                    tcp: true,
                    udp: false,
                    ipv4: true,
                    ipv6: wt.allow_ipv6,
                    encrypted: true,
                    remote_dns: true,
                    failure_class: None,
                    error: None,
                    service_checks: Vec::new(),
                },
                Err(e) => ProbeNodeResponse::err(true, Some(e.failure_class()), e.to_string()),
            }
        }
        NodeKind::Plugin(pl) => {
            let Some(reg) = plugin_registry else {
                return ProbeNodeResponse::err(
                    pl.is_encrypted_tunnel,
                    Some(FailureClass::NodeUnavailable),
                    "Plugin registry not provided for plugin node probe",
                );
            };
            match bootfi_transport::probe_plugin_transport(Arc::clone(&reg), pl, secrets, timeout)
                .await
            {
                Ok(resp) => ProbeNodeResponse {
                    ok: resp.ok,
                    rtt_ms: resp
                        .rtt_ms
                        .or_else(|| Some(started.elapsed().as_millis() as u32)),
                    tcp: resp.tcp,
                    udp: resp.udp,
                    ipv4: resp.ipv4,
                    ipv6: resp.ipv6,
                    encrypted: resp.encrypted && reg.is_trusted_signed(&pl.plugin_id),
                    remote_dns: resp.remote_dns,
                    failure_class: if resp.ok {
                        None
                    } else {
                        Some(FailureClass::NodeUnavailable)
                    },
                    error: resp.error.or(resp.detail.filter(|_| !resp.ok)),
                    service_checks: Vec::new(),
                },
                Err(e) => ProbeNodeResponse::err(false, Some(e.failure_class()), e.to_string()),
            }
        }
        NodeKind::ProxyPool(pp) => {
            let token = pp
                .auth_token_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose());
            let vless_uuid = pp
                .vless_uuid_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose());
            match probe_proxy_pool_with_secrets(pp, token, vless_uuid, timeout, protector.as_ref())
                .await
            {
                Ok(rtt_ms) => ProbeNodeResponse {
                    ok: true,
                    rtt_ms: Some(rtt_ms),
                    tcp: true,
                    udp: false,
                    ipv4: true,
                    ipv6: pp.allow_ipv6,
                    encrypted: !matches!(pp.pool_kind, bootfi_model::ProxyPoolKind::HttpProxyList),
                    remote_dns: true,
                    failure_class: None,
                    error: None,
                    service_checks: Vec::new(),
                },
                Err(e) => ProbeNodeResponse::err(true, Some(e.failure_class()), e.to_string()),
            }
        }
        NodeKind::DnsTunnel(dt) => {
            let tls = TlsClientProfile::default();
            match probe_dns_tunnel(dt, &tls, timeout, Arc::clone(&protector)).await {
                Ok(rtt_ms) => ProbeNodeResponse {
                    ok: true,
                    rtt_ms: Some(rtt_ms),
                    tcp: true,
                    udp: false,
                    ipv4: true,
                    ipv6: dt.allow_ipv6,
                    encrypted: true,
                    remote_dns: true,
                    failure_class: None,
                    error: None,
                    service_checks: Vec::new(),
                },
                Err(e) => ProbeNodeResponse::err(true, Some(e.failure_class()), e.to_string()),
            }
        }
        NodeKind::Hysteria2(h2) => {
            let encrypted = !h2.insecure
                || h2
                    .pin_sha256_hex
                    .as_deref()
                    .is_some_and(|p| !p.trim().is_empty());
            let Some(pw) = secrets.get(&h2.password_ref).map(|s| s.expose()) else {
                return ProbeNodeResponse::err(
                    encrypted,
                    Some(FailureClass::Auth),
                    "Missing Hysteria2 password secret".to_string(),
                );
            };
            let sal = h2
                .salamander_password_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|s| s.expose());
            let tls = TlsClientProfile::default();
            match bootfi_transport::probe_hysteria2(h2, pw, sal, &tls, timeout, protector.as_ref())
                .await
            {
                Ok(rtt_ms) => ProbeNodeResponse {
                    ok: true,
                    rtt_ms: Some(rtt_ms),
                    tcp: true,
                    udp: h2.udp_enabled,
                    ipv4: true,
                    ipv6: h2.allow_ipv6,
                    encrypted,
                    remote_dns: true,
                    failure_class: None,
                    error: None,
                    service_checks: Vec::new(),
                },
                Err(e) => ProbeNodeResponse::err(encrypted, Some(e.failure_class()), e.to_string()),
            }
        }
        NodeKind::Warp(w) => {
            let priv_key = w
                .private_key_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|s| s.expose());
            let tls = TlsClientProfile::default();
            match bootfi_transport::probe_warp_node(
                w,
                priv_key,
                &tls,
                timeout.min(Duration::from_millis(3000)),
                protector.as_ref(),
            )
            .await
            {
                Ok(rtt) => ProbeNodeResponse {
                    ok: true,
                    rtt_ms: Some(rtt),
                    tcp: w.mode == bootfi_model::WarpMode::WireGuardAwg,
                    udp: w.udp_enabled,
                    ipv4: w.local_ipv4.is_some() || w.mode == bootfi_model::WarpMode::MasqueH3,
                    ipv6: match w.mode {
                        bootfi_model::WarpMode::WireGuardAwg => w.local_ipv6.is_some(),
                        bootfi_model::WarpMode::MasqueH3 => w.allow_ipv6,
                    },
                    encrypted: true,
                    remote_dns: true,
                    failure_class: None,
                    error: None,
                    service_checks: Vec::new(),
                },
                Err(e) => ProbeNodeResponse::err(true, Some(e.failure_class()), e.to_string()),
            }
        }
        NodeKind::TrustTunnel(tt) => {
            let pw = tt
                .password_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|s| s.expose());
            let tls = TlsClientProfile::default();
            match bootfi_transport::probe_trusttunnel(tt, pw, &tls, timeout, protector.as_ref())
                .await
            {
                Ok(rtt_ms) => ProbeNodeResponse {
                    ok: true,
                    rtt_ms: Some(rtt_ms),
                    tcp: true,
                    udp: tt.udp_enabled,
                    ipv4: true,
                    ipv6: tt.allow_ipv6,
                    encrypted: true,
                    remote_dns: true,
                    failure_class: None,
                    error: None,
                    service_checks: Vec::new(),
                },
                Err(e) => ProbeNodeResponse::err(true, Some(e.failure_class()), e.to_string()),
            }
        }
        NodeKind::AnyTls(at) => {
            let Some(pw) = secrets.get(&at.password_ref).map(|s| s.expose()) else {
                return ProbeNodeResponse::err(
                    true,
                    Some(FailureClass::Auth),
                    "Missing AnyTLS password secret".to_string(),
                );
            };
            let tls = TlsClientProfile::default();
            match bootfi_transport::probe_anytls(at, pw, &tls, timeout, protector.as_ref()).await {
                Ok(rtt_ms) => ProbeNodeResponse {
                    ok: true,
                    rtt_ms: Some(rtt_ms),
                    tcp: true,
                    udp: at.udp_enabled,
                    ipv4: true,
                    ipv6: at.allow_ipv6,
                    encrypted: true,
                    remote_dns: true,
                    failure_class: None,
                    error: None,
                    service_checks: Vec::new(),
                },
                Err(e) => ProbeNodeResponse::err(true, Some(e.failure_class()), e.to_string()),
            }
        }
        NodeKind::TurnRelay(tr) => {
            let enc = matches!(tr.transport, bootfi_model::TurnTransport::Tls);
            let Some(pw) = secrets.get(&tr.password_ref).map(|s| s.expose()) else {
                return ProbeNodeResponse::err(
                    enc,
                    Some(FailureClass::Auth),
                    "Missing TURN password secret".to_string(),
                );
            };
            let tls = TlsClientProfile::default();
            match bootfi_transport::probe_turn_relay(tr, pw, &tls, timeout, protector.as_ref())
                .await
            {
                Ok(rtt_ms) => ProbeNodeResponse {
                    ok: true,
                    rtt_ms: Some(rtt_ms),
                    tcp: false,
                    udp: true,
                    ipv4: true,
                    ipv6: tr.allow_ipv6,
                    encrypted: enc,
                    remote_dns: false,
                    failure_class: None,
                    error: None,
                    service_checks: Vec::new(),
                },
                Err(e) => ProbeNodeResponse::err(enc, Some(e.failure_class()), e.to_string()),
            }
        }
        NodeKind::WebRtcSfu(sfu) => {
            let tok = sfu
                .auth_token_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|s| s.expose());
            let tls = TlsClientProfile::default();
            let enc = sfu
                .peer_pubkey_hex
                .as_deref()
                .map(str::trim)
                .is_some_and(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()));
            match bootfi_transport::probe_webrtc_sfu(sfu, tok, &tls, timeout, protector.as_ref())
                .await
            {
                Ok(rtt_ms) => ProbeNodeResponse {
                    ok: true,
                    rtt_ms: Some(rtt_ms),
                    tcp: true,
                    udp: false,
                    ipv4: true,
                    ipv6: sfu.allow_ipv6,
                    encrypted: enc,
                    remote_dns: true,
                    failure_class: None,
                    error: None,
                    service_checks: Vec::new(),
                },
                Err(e) => ProbeNodeResponse::err(enc, Some(e.failure_class()), e.to_string()),
            }
        }
        NodeKind::Vless(v) => {
            let encrypted = v.tls
                || v.reality_public_key_b64
                    .as_deref()
                    .is_some_and(|k| !k.trim().is_empty());
            let Some(uuid_str) = secrets.get(&v.uuid_ref).map(|s| s.expose()) else {
                return ProbeNodeResponse::err(
                    encrypted,
                    Some(FailureClass::Auth),
                    "Missing VLESS UUID secret".to_string(),
                );
            };
            let tls = TlsClientProfile::default();
            match bootfi_transport::probe_vless(v, uuid_str, &tls, timeout, Arc::clone(&protector))
                .await
            {
                Ok(rtt_ms) => ProbeNodeResponse {
                    ok: true,
                    rtt_ms: Some(rtt_ms),
                    tcp: true,
                    udp: v.udp_enabled,
                    ipv4: true,
                    ipv6: v.allow_ipv6,
                    encrypted,
                    remote_dns: true,
                    failure_class: None,
                    error: None,
                    service_checks: Vec::new(),
                },
                Err(e) => ProbeNodeResponse::err(encrypted, Some(e.failure_class()), e.to_string()),
            }
        }
        _ => ProbeNodeResponse::err(
            false,
            Some(FailureClass::NodeUnavailable),
            "handled in node_probe",
        ),
    }
}
