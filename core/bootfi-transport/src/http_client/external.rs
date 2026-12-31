use crate::dns_tunnel::connect_dns_tunnel;
use crate::error::TransportError;
use crate::proxy::{http_connect, https_connect, socks5_connect, ProxyAuth, ProxyTarget};
use crate::proxy_pool::{connect_proxy_pool_cached_with_secrets, ProxyIpPoolCache};
use crate::socket::SharedProtector;
use crate::tls::TlsClientProfile;
use crate::wss_relay::{
    connect_wss_tcp_relay_with_options, parse_authority, resolve_relay_addrs_with_policy,
    AsyncIoStream, WssRelayConnectReq,
};
use crate::xdrive::{connect_xdrive_relay_with_secrets, XdriveRelayConnectReq};
use crate::xhttp::{connect_xhttp_relay_with_options, XhttpRelayConnectReq};
use bootfi_model::{LocalCompatProfile, NodeConfig, NodeKind, SecretBundle};
use std::time::Duration;

pub(super) struct ExternalDialReq<'a> {
    pub(super) node: &'a NodeConfig,
    pub(super) secrets: &'a SecretBundle,
    pub(super) compat: &'a LocalCompatProfile,
    pub(super) target_host: &'a str,
    pub(super) target_port: u16,
    pub(super) allow_ipv6: bool,
    pub(super) timeout: Duration,
}

fn url_extract_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("wss://"))
        .or_else(|| trimmed.strip_prefix("http://"))
        .or_else(|| trimmed.strip_prefix("ws://"))?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let (host, _) = parse_authority(authority, 443).ok()?;
    Some(host.trim_end_matches('.').to_ascii_lowercase())
}

pub(super) fn node_matches_target_host(node: &NodeConfig, target_host: &str) -> bool {
    let t = target_host.trim_end_matches('.').to_ascii_lowercase();
    let host_opt: Option<String> = match &node.kind {
        NodeKind::Socks5(s) => Some(s.host.to_ascii_lowercase()),
        NodeKind::HttpProxy(h) => Some(h.host.to_ascii_lowercase()),
        NodeKind::HttpsProxy(h) => Some(h.host.to_ascii_lowercase()),
        NodeKind::WssRelay(w) => url_extract_host(&w.url),
        NodeKind::XhttpRelay(x) => url_extract_host(&x.url),
        NodeKind::XdriveRelay(x) => url_extract_host(&x.put_url_template),
        NodeKind::Vless(v) => Some(v.host.to_ascii_lowercase()),
        NodeKind::Hysteria2(h) => Some(h.host.to_ascii_lowercase()),
        NodeKind::TrustTunnel(tt) => Some(tt.host.to_ascii_lowercase()),
        NodeKind::AnyTls(a) => Some(a.host.to_ascii_lowercase()),
        NodeKind::WebRtcSfu(s) => url_extract_host(&s.signaling_url),
        NodeKind::ProxyPool(p) => p
            .worker_url
            .as_deref()
            .and_then(url_extract_host)
            .or_else(|| url_extract_host(&p.source_url)),
        NodeKind::DnsTunnel(d) => Some(d.domain.to_ascii_lowercase()),
        NodeKind::Direct
        | NodeKind::LocalCompat(_)
        | NodeKind::WireGuard(_)
        | NodeKind::Warp(_)
        | NodeKind::TurnRelay(_)
        | NodeKind::Plugin(_)
        | NodeKind::WasmTransport(_) => None,
    };
    host_opt.is_some_and(|h| h == t)
}

pub(super) fn is_external_http_node(node: &NodeConfig) -> bool {
    node.enabled
        && !matches!(
            node.kind,
            NodeKind::Direct
                | NodeKind::LocalCompat(_)
                | NodeKind::Warp(_)
                | NodeKind::TurnRelay(_)
                | NodeKind::WireGuard(_)
                | NodeKind::Plugin(_)
                | NodeKind::WasmTransport(_)
        )
}

pub(super) fn tls_http11_profile() -> TlsClientProfile {
    TlsClientProfile {
        classical_curves_only: true,
        alpn_http11: true,
        ..TlsClientProfile::default()
    }
}

pub(super) async fn dial_via_external_node(
    req: ExternalDialReq<'_>,
    protector: SharedProtector,
) -> Result<Box<dyn AsyncIoStream>, TransportError> {
    let ExternalDialReq {
        node,
        secrets,
        compat,
        target_host,
        target_port,
        allow_ipv6,
        timeout,
    } = req;
    let tls = tls_http11_profile();
    let target = ProxyTarget::Domain {
        host: target_host.to_string(),
        port: target_port,
    };
    match &node.kind {
        NodeKind::Socks5(s5) => {
            let addr = resolve_relay_addrs_with_policy(
                &s5.host,
                s5.port,
                allow_ipv6,
                timeout,
                protector.as_ref(),
                true,
            )
            .await?
            .into_iter()
            .next()
            .ok_or_else(|| TransportError::Protocol("SOCKS5 DNS empty".to_string()))?;
            let pw = s5
                .password_ref
                .as_ref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose().to_string());
            let auth = match (s5.username.as_deref(), pw.as_deref()) {
                (Some(u), Some(p)) => Some(ProxyAuth {
                    username: u,
                    password: p,
                    allow_plaintext_auth: s5.allow_insecure_plaintext_auth,
                }),
                _ => None,
            };
            Ok(Box::new(
                socks5_connect(addr, &target, auth, timeout, protector.as_ref()).await?,
            ))
        }
        NodeKind::HttpProxy(hp) => {
            let addr = resolve_relay_addrs_with_policy(
                &hp.host,
                hp.port,
                allow_ipv6,
                timeout,
                protector.as_ref(),
                true,
            )
            .await?
            .into_iter()
            .next()
            .ok_or_else(|| TransportError::Protocol("HTTP proxy DNS empty".to_string()))?;
            let pw = hp
                .password_ref
                .as_ref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose().to_string());
            let auth = match (hp.username.as_deref(), pw.as_deref()) {
                (Some(u), Some(p)) => Some(ProxyAuth {
                    username: u,
                    password: p,
                    allow_plaintext_auth: hp.allow_insecure_plaintext_auth,
                }),
                _ => None,
            };
            Ok(Box::new(
                http_connect(addr, &target, auth, timeout, protector.as_ref()).await?,
            ))
        }
        NodeKind::HttpsProxy(hsp) => {
            let addr = resolve_relay_addrs_with_policy(
                &hsp.host,
                hsp.port,
                allow_ipv6,
                timeout,
                protector.as_ref(),
                true,
            )
            .await?
            .into_iter()
            .next()
            .ok_or_else(|| TransportError::Protocol("HTTPS proxy DNS empty".to_string()))?;
            let pw = hsp
                .password_ref
                .as_ref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose().to_string());
            let auth = match (hsp.username.as_deref(), pw.as_deref()) {
                (Some(u), Some(p)) => Some((u, p)),
                _ => None,
            };
            let sni = hsp.sni_override.as_deref().unwrap_or(&hsp.host);
            let outer_tls = TlsClientProfile {
                classical_curves_only: hsp.allow_classical_curves_fallback,
                ..TlsClientProfile::default()
            };
            Ok(Box::new(
                https_connect(
                    addr,
                    sni,
                    &target,
                    auth,
                    &outer_tls,
                    timeout,
                    protector.as_ref(),
                )
                .await?,
            ))
        }
        NodeKind::WssRelay(wr) => {
            let tok = wr
                .auth_token_ref
                .as_ref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose().to_string());
            let (stream, _) = connect_wss_tcp_relay_with_options(
                WssRelayConnectReq {
                    cfg: wr,
                    target_host,
                    target_port,
                    auth_token: tok.as_deref(),
                    tls_profile: &tls,
                    compat,
                    edge_override: None,
                    outer_desync_override: None,
                    allow_cf_edge_discovery: true,
                    allow_outer_desync_cascade: true,
                    timeout,
                },
                protector.as_ref(),
            )
            .await?;
            Ok(Box::new(stream))
        }
        NodeKind::XhttpRelay(xr) => {
            let tok = xr
                .auth_token_ref
                .as_ref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose().to_string());
            let (stream, _) = connect_xhttp_relay_with_options(
                XhttpRelayConnectReq {
                    cfg: xr,
                    target_host,
                    target_port,
                    auth_token: tok.as_deref(),
                    tls_profile: &tls,
                    compat,
                    edge_override: None,
                    outer_desync_override: None,
                    allow_cf_edge_discovery: true,
                    allow_outer_desync_cascade: true,
                    timeout,
                },
                protector,
            )
            .await?;
            Ok(Box::new(stream))
        }
        NodeKind::XdriveRelay(xd) => {
            let tok = xd
                .auth_token_ref
                .as_ref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose().to_string());
            let s3 = xd
                .s3_secret_key_ref
                .as_ref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose().to_string());
            let (stream, _) = connect_xdrive_relay_with_secrets(
                XdriveRelayConnectReq {
                    cfg: xd,
                    target_host,
                    target_port,
                    auth_token: tok.as_deref(),
                    s3_secret_key: s3.as_deref(),
                    tls_profile: &tls,
                    compat,
                    edge_override: None,
                    outer_desync_override: None,
                    allow_cf_edge_discovery: true,
                    allow_outer_desync_cascade: true,
                    timeout,
                },
                protector,
            )
            .await?;
            Ok(Box::new(stream))
        }
        NodeKind::Vless(v) => {
            let uuid = secrets
                .get(&v.uuid_ref)
                .map(|s| s.expose())
                .unwrap_or_default();
            let (stream, _) = crate::vless::connect_vless_stream(
                crate::vless::VlessStreamConnectReq {
                    cfg: v,
                    uuid_str: uuid,
                    cmd: crate::vless::VlessCmd::Tcp,
                    target: &target,
                    edge_override: None,
                    compat,
                    tls_profile: &tls,
                    timeout,
                },
                protector,
            )
            .await?;
            Ok(Box::new(stream))
        }
        NodeKind::Hysteria2(h2) => {
            let pw = secrets
                .get(&h2.password_ref)
                .map(|s| s.expose())
                .unwrap_or_default();
            let sal = h2
                .salamander_password_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|s| s.expose());
            Ok(Box::new(
                crate::hysteria2::connect_hysteria2_tcp(
                    h2,
                    pw,
                    sal,
                    &target,
                    &tls,
                    timeout,
                    protector.as_ref(),
                )
                .await?,
            ))
        }
        NodeKind::TrustTunnel(tt) => {
            let pw = tt
                .password_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|s| s.expose());
            Ok(Box::new(
                crate::trusttunnel::connect_trusttunnel(
                    tt,
                    pw,
                    &target,
                    &tls,
                    timeout,
                    protector.as_ref(),
                )
                .await?,
            ))
        }
        NodeKind::AnyTls(at) => {
            let pw = secrets
                .get(&at.password_ref)
                .map(|s| s.expose())
                .unwrap_or_default();
            Ok(Box::new(
                crate::anytls::connect_anytls_tcp(
                    at,
                    pw,
                    &target,
                    &tls,
                    timeout,
                    protector.as_ref(),
                )
                .await?,
            ))
        }
        NodeKind::WebRtcSfu(sfu) => {
            let tok = sfu
                .auth_token_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|s| s.expose());
            Ok(Box::new(
                crate::webrtc_sfu::connect_webrtc_sfu(
                    crate::webrtc_sfu::WebRtcSfuConnectReq {
                        cfg: sfu,
                        token: tok,
                        target_host,
                        target_port,
                        tls_profile: &tls,
                        compat,
                        timeout,
                    },
                    protector.as_ref(),
                )
                .await?,
            ))
        }
        NodeKind::DnsTunnel(dt) => Ok(Box::new(
            connect_dns_tunnel(
                dt,
                target_host,
                target_port,
                &tls,
                compat,
                timeout,
                protector,
            )
            .await?,
        )),
        NodeKind::ProxyPool(pp) => {
            let tok = pp
                .auth_token_ref
                .as_ref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose().to_string());
            let uuid = pp
                .vless_uuid_ref
                .as_ref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose().to_string());
            let cache = ProxyIpPoolCache::default();
            let (stream, _) = connect_proxy_pool_cached_with_secrets(
                &cache,
                crate::proxy_pool::ProxyPoolConnectReq {
                    cfg: pp,
                    target_host,
                    target_port,
                    source_auth_token: tok.as_deref(),
                    vless_uuid: uuid.as_deref(),
                    tls_profile: &tls,
                    compat,
                    edge_override: None,
                    outer_desync_override: None,
                    timeout,
                },
                protector,
            )
            .await?;
            Ok(Box::new(stream))
        }
        _ => Err(TransportError::InvalidConfig(
            "unsupported external node kind for resilient HTTP".to_string(),
        )),
    }
}
