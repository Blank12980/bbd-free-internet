use crate::cloudflare_edge::{
    discover_reachable_cloudflare_edge, is_cloudflare_discord_eligible_host, is_cloudflare_ip,
    CLOUDFLARE_ALT_HTTPS_PORTS,
};
use crate::diag_l7::{
    parse_desync_strategy_name, probe_target_via_external_node_layered, probe_tls_http_l7,
    ExternalProbeError, L7ProbeSpec,
};
use crate::dns::{
    build_dns_query, extract_dns_answers, resolve_dns_doh, resolve_dns_doh_desync,
    resolve_dns_doh_with_desync_fallback,
};
use crate::error::TransportError;
use crate::google_gfe::{discover_reachable_google_gfe_ip, is_google_gfe_eligible_host};
use crate::local_compat::{
    resolve_sni_override_mode, resolve_strategy, strategy_family, strategy_name, strategy_tcp_mss,
    strategy_tcp_window_clamp, strategy_to_desync_mode, DesyncFirstWriteStream, DesyncStrategy,
    StrategyFamily, WAVE1_STRATEGIES, WAVE2_STRATEGIES,
};
use crate::socket::{
    connect_tcp_protected, connect_tcp_protected_with_opts, SharedProtector, SocketProtector,
};
use crate::telegram_ws::{
    build_ws_relay_request_path, cloudflare_relay_edge_fallbacks, is_telegram_dc_ip,
    parse_telegram_ws_relay_url, probe_cf_proxy_for_dc_filtered, probe_telegram_ws_e2e_over_stream,
    telegram_ip_to_dc, verify_mtproto_over_tcp, TELEGRAM_WS_PRIMARY_GATEWAY_IP,
};
use crate::tls::{connect_tls_stream, TlsClientProfile};
use crate::whatsapp_vip::{
    discover_reachable_whatsapp_vip_ip, is_same_whatsapp_blocked_prefix, is_whatsapp_chat_host,
    is_whatsapp_mmx_eligible_host, prioritize_distinct_prefix_ips, verify_whatsapp_noise_over_tcp,
    whatsapp_chat_fallback_addrs,
};
use bootfi_model::{
    is_private_or_lan_ip, AvailabilityDiagMode, AvailabilityDiagReport, AvailabilityDiagRequest,
    AvailabilityDiagSummary, BlockRootCause, DiagProgressEvent, DomainProfileConfig,
    DomainRouteAction, DomainStrategyMethod, LocalCompatProfile, LockLayerState, NodeKind,
    ResolvedDomainStrategy, SecretBundle, ServiceCheckStatus, ServiceTargetReport,
    StrategyProbeResult, TcpDesyncMode,
};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

pub type DiagProgressSink = Arc<dyn Fn(DiagProgressEvent) + Send + Sync>;

const MAX_PARALLEL_PROBES: usize = 24;
const BODY_PROBE_CAP_BYTES: usize = 20_480;

#[derive(Clone, Copy)]
struct TargetSpec {
    id: &'static str,
    category: &'static str,
    label: &'static str,
    host: &'static str,
    port: u16,
    is_tls: bool,
    fixed_ip: Option<[u8; 4]>,
    check_http80: bool,
    check_body_probe: bool,
    check_quic: bool,
    check_ws_upgrade: bool,
}

#[derive(Clone)]
struct DynTargetSpec {
    id: String,
    category: String,
    label: String,
    host: String,
    port: u16,
    is_tls: bool,
    fixed_ip: Option<[u8; 4]>,
    check_http80: bool,
    check_body_probe: bool,
    check_quic: bool,
    check_ws_upgrade: bool,
    profile_id: Option<String>,
    service_id: Option<String>,
    strategy_chain: Vec<DomainStrategyMethod>,
    l7_spec: Option<L7ProbeSpec>,
}

impl From<TargetSpec> for DynTargetSpec {
    fn from(s: TargetSpec) -> Self {
        Self {
            id: s.id.to_string(),
            category: s.category.to_string(),
            label: s.label.to_string(),
            host: s.host.to_string(),
            port: s.port,
            is_tls: s.is_tls,
            fixed_ip: s.fixed_ip,
            check_http80: s.check_http80,
            check_body_probe: s.check_body_probe,
            check_quic: s.check_quic,
            check_ws_upgrade: s.check_ws_upgrade
                && !s.host.eq_ignore_ascii_case(crate::gateway::HOST),
            profile_id: None,
            service_id: None,
            strategy_chain: Vec::new(),
            l7_spec: s
                .host
                .eq_ignore_ascii_case(crate::gateway::HOST)
                .then(crate::gateway::spec),
        }
    }
}

#[cfg(test)]
fn build_targets_from_domain_profiles(
    profiles: &[DomainProfileConfig],
    mode: AvailabilityDiagMode,
) -> Vec<DynTargetSpec> {
    build_targets_from_domain_profiles_scoped(profiles, mode, false)
}

fn build_targets_from_domain_profiles_scoped(
    profiles: &[DomainProfileConfig],
    mode: AvailabilityDiagMode,
    focused: bool,
) -> Vec<DynTargetSpec> {
    let mut out = Vec::new();
    let mut seen_keys = HashSet::new();

    for prof in profiles {
        if !prof.enabled {
            continue;
        }
        let chain = if prof.strategy_chain.is_empty() {
            vec![
                DomainStrategyMethod::Direct,
                DomainStrategyMethod::DpiDesync,
                DomainStrategyMethod::UserProxy,
                DomainStrategyMethod::WssRelay,
            ]
        } else {
            prof.strategy_chain
                .iter()
                .copied()
                .filter(|m| {
                    !matches!(
                        m,
                        DomainStrategyMethod::SmartDns | DomainStrategyMethod::SmartDnsWithDesync
                    )
                })
                .collect()
        };

        for rule in &prof.rules {
            if !rule.enabled || matches!(rule.action, DomainRouteAction::Block) {
                continue;
            }
            let is_tg = rule.telegram_ws_bridge || rule.id == "telegram";
            if rule.probes.is_empty() {
                if let Some(first_domain) = rule.domains.first() {
                    let norm = first_domain
                        .trim()
                        .trim_start_matches("*.")
                        .to_ascii_lowercase();
                    if !norm.is_empty() && seen_keys.insert(format!("{norm}:443")) {
                        out.push(DynTargetSpec {
                            id: format!("{}_{}", prof.id, rule.id),
                            category: rule.id.clone(),
                            label: rule.label.clone(),
                            host: norm,
                            port: 443,
                            is_tls: true,
                            fixed_ip: None,
                            check_http80: false,
                            check_body_probe: false,
                            check_quic: false,
                            check_ws_upgrade: is_tg,
                            profile_id: Some(prof.id.clone()),
                            service_id: Some(rule.id.clone()),
                            strategy_chain: chain.clone(),
                            l7_spec: Some(L7ProbeSpec {
                                http_path: "/".to_string(),
                                ok_http_statuses: Vec::new(),
                                geo_block_markers: Vec::new(),
                                check_geo_block: false,
                                check_body_20kb: false,
                            }),
                        });
                    }
                }
            } else {
                let probe_limit = if mode == AvailabilityDiagMode::Quick {
                    2
                } else {
                    rule.probes.len()
                };
                for (p_idx, probe) in rule.probes.iter().take(probe_limit).enumerate() {
                    let norm_host = probe.host.trim().to_ascii_lowercase();
                    if norm_host.is_empty() {
                        continue;
                    }
                    let dedup_key = format!("{}:{}", norm_host, probe.port);
                    if !seen_keys.insert(dedup_key) {
                        continue;
                    }
                    let fixed_ip = norm_host.parse::<Ipv4Addr>().ok().map(|v4| v4.octets());
                    let suffix = if p_idx == 0 {
                        String::new()
                    } else {
                        format!("_{}", p_idx + 1)
                    };
                    out.push(DynTargetSpec {
                        id: format!("{}_{}{}", prof.id, rule.id, suffix),
                        category: rule.id.clone(),
                        label: if p_idx == 0 {
                            rule.label.clone()
                        } else {
                            format!("{} ({})", rule.label, probe.host)
                        },
                        host: norm_host,
                        port: probe.port,
                        is_tls: probe.is_tls,
                        fixed_ip,
                        check_http80: false,
                        check_body_probe: probe.check_body_20kb,
                        check_quic: probe.check_quic && !rule.block_quic_443,
                        check_ws_upgrade: probe.check_ws_upgrade
                            && !probe.host.eq_ignore_ascii_case(crate::gateway::HOST),
                        profile_id: Some(prof.id.clone()),
                        service_id: Some(rule.id.clone()),
                        strategy_chain: chain.clone(),
                        l7_spec: probe.is_tls.then(|| L7ProbeSpec::from(probe)),
                    });
                }
            }

            if is_tg && !focused && seen_keys.insert("kws2.web.telegram.org:443".to_string()) {
                out.push(DynTargetSpec {
                    id: "telegram_ws2".to_string(),
                    category: "telegram".to_string(),
                    label: format!("{} (WS DC2)", rule.label),
                    host: "kws2.web.telegram.org".to_string(),
                    port: 443,
                    is_tls: true,
                    fixed_ip: Some([149, 154, 167, 220]),
                    check_http80: false,
                    check_body_probe: false,
                    check_quic: false,
                    check_ws_upgrade: true,
                    profile_id: Some(prof.id.clone()),
                    service_id: Some(rule.id.clone()),
                    strategy_chain: chain.clone(),
                    l7_spec: None,
                });
            }
            if is_tg
                && !focused
                && mode == AvailabilityDiagMode::Full
                && seen_keys.insert("kws4.web.telegram.org:443".to_string())
            {
                out.push(DynTargetSpec {
                    id: "telegram_ws4".to_string(),
                    category: "telegram".to_string(),
                    label: format!("{} (WS DC4)", rule.label),
                    host: "kws4.web.telegram.org".to_string(),
                    port: 443,
                    is_tls: true,
                    fixed_ip: None,
                    check_http80: false,
                    check_body_probe: false,
                    check_quic: false,
                    check_ws_upgrade: true,
                    profile_id: Some(prof.id.clone()),
                    service_id: Some(rule.id.clone()),
                    strategy_chain: chain.clone(),
                    l7_spec: None,
                });
            }
        }
    }
    out
}

const QUICK_TARGETS: &[TargetSpec] = &[
    TargetSpec {
        id: "youtube_web",
        category: "youtube",
        label: "YouTube Web",
        host: "www.youtube.com",
        port: 443,
        is_tls: true,
        fixed_ip: None,
        check_http80: false,
        check_body_probe: true,
        check_quic: true,
        check_ws_upgrade: false,
    },
    TargetSpec {
        id: "youtube_app_api",
        category: "youtube",
        label: "YouTube App API",
        host: "youtubei.googleapis.com",
        port: 443,
        is_tls: true,
        fixed_ip: None,
        check_http80: false,
        check_body_probe: false,
        check_quic: false,
        check_ws_upgrade: false,
    },
    TargetSpec {
        id: "youtube_cdn",
        category: "youtube",
        label: "YouTube Video CDN",
        host: "redirector.googlevideo.com",
        port: 443,
        is_tls: true,
        fixed_ip: None,
        check_http80: false,
        check_body_probe: false,
        check_quic: false,
        check_ws_upgrade: false,
    },
    TargetSpec {
        id: "telegram_dc2_ip",
        category: "telegram",
        label: "Telegram DC2 IP",
        host: "149.154.167.50",
        port: 443,
        is_tls: false,
        fixed_ip: Some([149, 154, 167, 50]),
        check_http80: false,
        check_body_probe: false,
        check_quic: false,
        check_ws_upgrade: false,
    },
    TargetSpec {
        id: "telegram_ws2",
        category: "telegram",
        label: "Telegram WS Gateway",
        host: "kws2.web.telegram.org",
        port: 443,
        is_tls: true,
        fixed_ip: Some([149, 154, 167, 220]),
        check_http80: false,
        check_body_probe: false,
        check_quic: false,
        check_ws_upgrade: true,
    },
    TargetSpec {
        id: "discord_web",
        category: "discord",
        label: "Discord",
        host: "discord.com",
        port: 443,
        is_tls: true,
        fixed_ip: None,
        check_http80: false,
        check_body_probe: false,
        check_quic: false,
        check_ws_upgrade: false,
    },
    TargetSpec {
        id: "whatsapp_chat",
        category: "whatsapp",
        label: "WhatsApp Chat",
        host: "e1.whatsapp.net",
        port: 443,
        is_tls: false,
        fixed_ip: None,
        check_http80: false,
        check_body_probe: false,
        check_quic: false,
        check_ws_upgrade: false,
    },
];

const FULL_EXTRA_TARGETS: &[TargetSpec] = &[
    TargetSpec {
        id: "youtube_thumbs",
        category: "youtube",
        label: "YouTube Thumbnails",
        host: "i.ytimg.com",
        port: 443,
        is_tls: true,
        fixed_ip: None,
        check_http80: false,
        check_body_probe: true,
        check_quic: false,
        check_ws_upgrade: false,
    },
    TargetSpec {
        id: "whatsapp_web",
        category: "whatsapp",
        label: "WhatsApp Web",
        host: "web.whatsapp.com",
        port: 443,
        is_tls: true,
        fixed_ip: None,
        check_http80: false,
        check_body_probe: false,
        check_quic: false,
        check_ws_upgrade: false,
    },
    TargetSpec {
        id: "telegram_dc4_ip",
        category: "telegram",
        label: "Telegram DC4 IP",
        host: "149.154.167.91",
        port: 443,
        is_tls: false,
        fixed_ip: Some([149, 154, 167, 91]),
        check_http80: false,
        check_body_probe: false,
        check_quic: false,
        check_ws_upgrade: false,
    },
    TargetSpec {
        id: "telegram_dc5_ip",
        category: "telegram",
        label: "Telegram DC5 IP",
        host: "91.108.56.100",
        port: 443,
        is_tls: false,
        fixed_ip: Some([91, 108, 56, 100]),
        check_http80: false,
        check_body_probe: false,
        check_quic: false,
        check_ws_upgrade: false,
    },
    TargetSpec {
        id: "telegram_ws4",
        category: "telegram",
        label: "Telegram WS DC4",
        host: "kws4.web.telegram.org",
        port: 443,
        is_tls: true,
        fixed_ip: Some([149, 154, 167, 220]),
        check_http80: false,
        check_body_probe: false,
        check_quic: false,
        check_ws_upgrade: true,
    },
    TargetSpec {
        id: "discord_gw",
        category: "discord",
        label: "Discord Gateway",
        host: "gateway.discord.gg",
        port: 443,
        is_tls: true,
        fixed_ip: None,
        check_http80: false,
        check_body_probe: true,
        check_quic: true,
        check_ws_upgrade: false,
    },
    TargetSpec {
        id: "github_web",
        category: "reference",
        label: "GitHub (Ref)",
        host: "github.com",
        port: 443,
        is_tls: true,
        fixed_ip: None,
        check_http80: true,
        check_body_probe: true,
        check_quic: false,
        check_ws_upgrade: false,
    },
];

#[derive(Clone, Copy)]
struct DohEndpoint {
    ip: [u8; 4],
    label: &'static str,
    host: &'static str,
    path: &'static str,
}

const PRIMARY_DOH_ENDPOINTS: &[DohEndpoint] = &[
    DohEndpoint {
        ip: [9, 9, 9, 9],
        label: "9.9.9.9",
        host: "dns.quad9.net",
        path: "/dns-query",
    },
    DohEndpoint {
        ip: [1, 1, 1, 1],
        label: "1.1.1.1",
        host: "one.one.one.one",
        path: "/dns-query",
    },
    DohEndpoint {
        ip: [8, 8, 8, 8],
        label: "8.8.8.8",
        host: "dns.google",
        path: "/dns-query",
    },
    DohEndpoint {
        ip: [94, 140, 14, 140],
        label: "94.140.14.140",
        host: "unfiltered.adguard-dns.com",
        path: "/dns-query",
    },
];

const SECONDARY_DOH_ENDPOINTS: &[DohEndpoint] = &[
    DohEndpoint {
        ip: [194, 242, 2, 2],
        label: "194.242.2.2",
        host: "dns.mullvad.net",
        path: "/dns-query",
    },
    DohEndpoint {
        ip: [208, 67, 222, 222],
        label: "208.67.222.222",
        host: "dns.opendns.com",
        path: "/dns-query",
    },
    DohEndpoint {
        ip: [149, 112, 112, 112],
        label: "149.112.112.112",
        host: "dns.quad9.net",
        path: "/dns-query",
    },
    DohEndpoint {
        ip: [94, 140, 15, 15],
        label: "94.140.15.15",
        host: "unfiltered.adguard-dns.com",
        path: "/dns-query",
    },
];

#[derive(Clone)]
struct WorkingDoh {
    addr: SocketAddr,
    host: &'static str,
    path: &'static str,
    label: &'static str,
    rtt_ms: u32,
    use_desync: bool,
}

/// Parses an HTTP/80 response header prefix and detects ISP DPI block redirects.
pub fn classify_http80_response(raw: &str, expected_host: &str) -> (Option<u16>, bool) {
    let mut lines = raw.lines();
    let status = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok());

    let mut redirect_suspected = false;
    if let Some(code) = status {
        if (300..=399).contains(&code) {
            for line in lines {
                let lower = line.to_ascii_lowercase();
                if let Some(loc) = lower.strip_prefix("location:") {
                    let target = loc.trim();
                    let expected_lower = expected_host.to_ascii_lowercase();
                    let domain_tail = expected_lower
                        .strip_prefix("www.")
                        .unwrap_or(&expected_lower);
                    if !target.starts_with('/') && !target.contains(domain_tail) {
                        redirect_suspected = true;
                    }
                }
            }
        }
    }
    (status, redirect_suspected)
}

/// A protected Initial for wire-format checks. Network probes supply the real server name.
pub fn build_minimal_quic_initial() -> Vec<u8> {
    crate::quic_probe::sample_initial().unwrap_or_else(|| {
        tracing::warn!("Cannot construct diagnostic QUIC Initial");
        Vec::new()
    })
}

/// Performs a lightweight HTTP/80 HEAD probe to catch clear-text DPI RSTs or block-page redirects.
async fn probe_http80(
    ip: IpAddr,
    host: &str,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> (Option<u16>, bool) {
    let Ok(mut tcp) =
        connect_tcp_protected(SocketAddr::new(ip, 80), timeout, protector, true).await
    else {
        return (None, false);
    };
    let req = format!("HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    if !matches!(
        tokio::time::timeout(timeout, async {
            tcp.write_all(req.as_bytes()).await?;
            tcp.flush().await
        })
        .await,
        Ok(Ok(()))
    ) {
        return (None, false);
    }
    let mut buf = [0u8; 1024];
    let n = match tokio::time::timeout(timeout, tcp.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => n,
        Ok(Ok(_)) | Ok(Err(_)) => return (None, true),
        Err(_) => return (None, false),
    };
    let head = String::from_utf8_lossy(&buf[..n]);
    classify_http80_response(&head, host)
}

/// Evaluates whether an HTTP/TLS body probe has received a complete response (even < 20 KB,
/// e.g. `Content-Length: 0` or `404`), transferred `cap_bytes`, or suffered a truncated stall.
pub fn evaluate_http_body_probe_completion(
    raw: &[u8],
    cap_bytes: usize,
    eof_or_close_without_notify: bool,
) -> Option<bool> {
    if raw.len() >= cap_bytes {
        return Some(true);
    }
    if let Some(hdr_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        let head = String::from_utf8_lossy(&raw[..hdr_end]);
        let mut content_length: Option<usize> = None;
        let mut is_chunked = false;
        for line in head.lines() {
            let lower = line.to_ascii_lowercase();
            if let Some(rest) = lower.strip_prefix("content-length:") {
                if let Ok(len) = rest.trim().parse::<usize>() {
                    content_length = Some(len);
                }
            } else if lower.starts_with("transfer-encoding:") && lower.contains("chunked") {
                is_chunked = true;
            }
        }
        let body = &raw[hdr_end + 4..];
        if content_length.is_some_and(|cl| body.len() >= cl) {
            return Some(true);
        }
        if is_chunked && (body.starts_with(b"0\r\n\r\n") || body.ends_with(b"\r\n0\r\n\r\n")) {
            return Some(true);
        }
        if eof_or_close_without_notify {
            if let Some(cl) = content_length {
                return Some(body.len() >= cl);
            }
            if is_chunked {
                return Some(false);
            }
            return Some(!raw.is_empty());
        }
    } else if eof_or_close_without_notify {
        return Some(false);
    }
    None
}

/// Probes whether an established TLS stream can transfer >16–20 KB (or finish its HTTP response)
/// cleanly without stalling or resetting mid-body.
pub async fn probe_tls_body_20kb<S>(
    tls: &mut crate::TlsStream<S>,
    host: &str,
    timeout: Duration,
) -> (bool, u32)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let req = crate::diag_l7::build_l7_http_get_request(host, "/");
    if !matches!(
        tokio::time::timeout(timeout, async {
            tls.write_all(req.as_bytes()).await?;
            tls.flush().await
        })
        .await,
        Ok(Ok(()))
    ) {
        return (false, 0);
    }

    let mut raw = Vec::with_capacity(BODY_PROBE_CAP_BYTES.min(24_576));
    let mut buf = [0u8; 4096];
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Some(done) = evaluate_http_body_probe_completion(&raw, BODY_PROBE_CAP_BYTES, false) {
            return (done, ((raw.len() + 512) / 1024) as u32);
        }
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            return (false, (raw.len() / 1024) as u32);
        }
        match tokio::time::timeout(rem, tls.read(&mut buf)).await {
            Ok(Ok(0)) => {
                let ok = evaluate_http_body_probe_completion(&raw, BODY_PROBE_CAP_BYTES, true)
                    == Some(true);
                let kb = if ok {
                    ((raw.len() + 512) / 1024) as u32
                } else {
                    (raw.len() / 1024) as u32
                };
                return (ok, kb);
            }
            Ok(Ok(n)) => raw.extend_from_slice(&buf[..n]),
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                let ok = evaluate_http_body_probe_completion(&raw, BODY_PROBE_CAP_BYTES, true)
                    == Some(true);
                let kb = if ok {
                    ((raw.len() + 512) / 1024) as u32
                } else {
                    (raw.len() / 1024) as u32
                };
                return (ok, kb);
            }
            Ok(Err(_)) | Err(_) => return (false, (raw.len() / 1024) as u32),
        }
    }
}

fn doh_desync_compat() -> LocalCompatProfile {
    LocalCompatProfile {
        tcp_split_pos: Some(2),
        tls_record_split: true,
        ..Default::default()
    }
}

async fn probe_doh_endpoint(
    ep: DohEndpoint,
    timeout: Duration,
    use_desync: bool,
    protector: &dyn SocketProtector,
) -> Option<WorkingDoh> {
    let query = build_dns_query(0x5a01, "example.com", 1).ok()?;
    let tls = TlsClientProfile::default();
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ep.ip)), 443);
    let started = Instant::now();
    let resp = if use_desync {
        let compat = doh_desync_compat();
        resolve_dns_doh_desync(
            addr, ep.host, ep.path, &query, &tls, &compat, timeout, protector,
        )
        .await
        .ok()?
    } else {
        resolve_dns_doh(addr, ep.host, ep.path, &query, &tls, timeout, protector)
            .await
            .ok()?
    };
    let (ips, _) = extract_dns_answers(&resp)?;
    if !ips.iter().any(|ip| !is_private_or_lan_ip(*ip)) {
        return None;
    }
    Some(WorkingDoh {
        addr,
        host: ep.host,
        path: ep.path,
        label: ep.label,
        rtt_ms: started.elapsed().as_millis() as u32,
        use_desync,
    })
}

async fn probe_doh_batch(
    endpoints: &'static [DohEndpoint],
    timeout: Duration,
    use_desync: bool,
    protector: &SharedProtector,
) -> Vec<WorkingDoh> {
    let mut set = JoinSet::new();
    for &ep in endpoints {
        let prot_c = Arc::clone(protector);
        set.spawn(
            async move { probe_doh_endpoint(ep, timeout, use_desync, prot_c.as_ref()).await },
        );
    }
    let mut out = Vec::with_capacity(endpoints.len());
    while let Some(joined) = set.join_next().await {
        if let Ok(Some(hit)) = joined {
            out.push(hit);
        }
    }
    out
}

async fn resolve_via_doh_ips(
    host: &str,
    doh_list: &[WorkingDoh],
    dns_timeout: Duration,
    protector: &SharedProtector,
) -> (Vec<IpAddr>, Option<u32>) {
    let started = Instant::now();
    let tls = TlsClientProfile::default();
    let mut set = JoinSet::new();
    for doh in doh_list.iter().take(4) {
        for qtype in [1u16, 28u16] {
            let id = rand::random();
            let expected_host = host.trim_end_matches('.').to_ascii_lowercase();
            let Ok(query) = build_dns_query(id, host, qtype) else {
                continue;
            };
            let addr = doh.addr;
            let doh_host = doh.host;
            let doh_path = doh.path;
            let tls_c = tls.clone();
            let prot_c = Arc::clone(protector);
            set.spawn(async move {
                let mut ips_out = Vec::with_capacity(4);
                if let Ok(resp) = resolve_dns_doh_with_desync_fallback(
                    addr,
                    doh_host,
                    doh_path,
                    &query,
                    &tls_c,
                    dns_timeout,
                    prot_c.as_ref(),
                )
                .await
                {
                    if crate::dns::parse_dns_question(&resp) != Some((id, expected_host, qtype))
                        || resp[2] & 0xfa != 0x80
                        || resp[3] & 15 != 0
                        || resp[4..6] != [0, 1]
                    {
                        return ips_out;
                    }
                    if let Some((ips, _)) = extract_dns_answers(&resp) {
                        for ip in ips.into_iter().take(32) {
                            if (ip.is_ipv4() == (qtype == 1))
                                && !is_private_or_lan_ip(ip)
                                && !ips_out.contains(&ip)
                            {
                                ips_out.push(ip);
                            }
                        }
                    }
                }
                ips_out
            });
        }
    }

    let mut out = Vec::with_capacity(8);
    let mut first_ms = None;
    while let Some(res) = set.join_next().await {
        if let Ok(ips) = res {
            if !ips.is_empty() && first_ms.is_none() {
                first_ms = Some(started.elapsed().as_millis() as u32);
            }
            for ip in ips {
                if !out.contains(&ip) {
                    out.push(ip);
                }
            }
        }
    }
    (prioritize_distinct_prefix_ips(out, &[], 6), first_ms)
}

/// Use one already approved resolver, at most one AliasMode hop, and the same DNS deadline.
/// Bindings are discarded at the end of discovery. The original hostname is used for TLS.
async fn discover_binding(
    host: &str,
    doh: &WorkingDoh,
    timeout: Duration,
    protector: &SharedProtector,
) -> Option<crate::dns::bindings::Binding> {
    let started = Instant::now();
    let lookup = async {
        let mut name = host.to_owned();
        let mut ttl = u32::MAX;
        for _ in 0..2 {
            let id = rand::random();
            let query = build_dns_query(id, &name, 65).ok()?;
            let response = resolve_dns_doh_with_desync_fallback(
                doh.addr,
                doh.host,
                doh.path,
                &query,
                &TlsClientProfile::default(),
                timeout,
                protector.as_ref(),
            )
            .await
            .ok()?;
            let mut record = crate::dns::bindings::service_binding(&response, id, &name, 65)?;
            ttl = ttl.min(record.ttl);
            if record.priority == 0 {
                if record.target == name || record.target == host {
                    return None;
                }
                name = record.target;
                continue;
            }
            if record.http11 && record.ips.is_empty() {
                let target = if record.target.is_empty() {
                    &name
                } else {
                    &record.target
                };
                if target != host {
                    record.ips =
                        resolve_via_doh_ips(target, std::slice::from_ref(doh), timeout, protector)
                            .await
                            .0;
                }
            }
            record.ttl = ttl;
            return (started.elapsed().as_secs() < u64::from(ttl)).then_some(record);
        }
        None
    };
    tokio::time::timeout(timeout, lookup).await.ok().flatten()
}

fn prioritize_paths(ips: &mut Vec<IpAddr>, hints: &[IpAddr]) {
    if let Some(ip) = hints.iter().find(|ip| !ips.contains(ip)) {
        ips.insert(ips.len().min(1), *ip);
    }
    if let Some(first) = ips.first() {
        if let Some(other) = ips.iter().position(|ip| ip.is_ipv4() != first.is_ipv4()) {
            ips[1..=other].rotate_right(1);
        }
    }
    ips.truncate(6);
}

/// Resolves a domain to up to 6 non-private IPs across distinct prefixes (IPv4 preferred) using
/// protected DoH FIRST (never blocking on Android TUN bionic DNS), falling back to
/// `tokio::net::lookup_host` only when `doh_list` is empty.
async fn resolve_target_ips(
    host: &str,
    port: u16,
    doh_list: &[WorkingDoh],
    dns_timeout: Duration,
    protector: &SharedProtector,
) -> (Vec<IpAddr>, Option<u32>, bool) {
    let started = Instant::now();
    if !doh_list.is_empty() {
        let (ips, ms) = resolve_via_doh_ips(host, doh_list, dns_timeout, protector).await;
        return (ips, ms, false);
    }

    let sys_res = tokio::time::timeout(dns_timeout, tokio::net::lookup_host((host, port))).await;
    let mut hijacked = false;
    if let Ok(Ok(addrs)) = sys_res {
        let mut raw_ips = Vec::new();
        for sa in addrs {
            let ip = sa.ip();
            if is_private_or_lan_ip(ip) {
                hijacked = true;
                continue;
            }
            if !raw_ips.contains(&ip) {
                raw_ips.push(ip);
            }
        }
        let ordered = prioritize_distinct_prefix_ips(raw_ips, &[], 6);
        if !ordered.is_empty() {
            return (
                ordered,
                Some(started.elapsed().as_millis() as u32),
                hijacked,
            );
        }
    }

    (Vec::new(), None, hijacked)
}

async fn resolve_target_ip(
    host: &str,
    port: u16,
    doh_list: &[WorkingDoh],
    dns_timeout: Duration,
    protector: &SharedProtector,
) -> (Option<IpAddr>, Option<u32>, bool) {
    let (ips, ms, hijacked) =
        resolve_target_ips(host, port, doh_list, dns_timeout, protector).await;
    (ips.into_iter().next(), ms, hijacked)
}

fn is_same_registrable_redirect(expected_host: &str, location: &str) -> bool {
    let trimmed = location.trim();
    if trimmed.starts_with('/') {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    let expected_lower = expected_host.trim().to_ascii_lowercase();
    let without_scheme = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"));
    let Some(rest) = without_scheme else {
        return false;
    };
    let redir_host = rest
        .split('/')
        .next()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .trim_end_matches('.');
    if redir_host.is_empty() {
        return false;
    }
    let expected_root = expected_lower
        .strip_prefix("www.")
        .unwrap_or(&expected_lower);
    if redir_host == expected_root || redir_host.ends_with(&format!(".{expected_root}")) {
        return true;
    }
    expected_root == "ya.ru" && (redir_host == "yandex.ru" || redir_host.ends_with(".yandex.ru"))
}

fn validate_base_http_head(raw: &str, host: &str, expected_statuses: &[u16]) -> bool {
    let mut lines = raw.lines();
    let Some(status) = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
    else {
        return false;
    };
    if !expected_statuses.contains(&status) {
        return false;
    }
    if (300..=399).contains(&status) {
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("location") {
                    return is_same_registrable_redirect(host, v);
                }
            }
        }
        return false;
    }
    true
}

async fn probe_base_host_with_path(
    host: &str,
    path: &str,
    expected_statuses: &[u16],
    doh_list: &[WorkingDoh],
    timeout: Duration,
    protector: &SharedProtector,
) -> bool {
    let (ip_opt, _, _) = resolve_target_ip(host, 443, doh_list, timeout, protector).await;
    let Some(ip) = ip_opt else {
        return false;
    };
    let Ok(tcp) =
        connect_tcp_protected(SocketAddr::new(ip, 443), timeout, protector.as_ref(), true).await
    else {
        return false;
    };
    let tls_profile = TlsClientProfile {
        alpn_http11: true,
        ..TlsClientProfile::default()
    };
    let Ok(mut tls) = connect_tls_stream(tcp, host, &tls_profile, timeout).await else {
        return false;
    };
    let req = format!("HEAD {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    if !matches!(
        tokio::time::timeout(timeout, async {
            tls.write_all(req.as_bytes()).await?;
            tls.flush().await
        })
        .await,
        Ok(Ok(()))
    ) {
        return false;
    }
    let deadline = tokio::time::Instant::now() + timeout;
    let mut raw = Vec::with_capacity(512);
    let mut buf = [0u8; 512];
    while raw.len() < 2048 {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            return false;
        }
        match tokio::time::timeout(rem, tls.read(&mut buf)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                raw.extend_from_slice(&buf[..n]);
                if raw.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            _ => return false,
        }
    }
    if raw.is_empty() {
        return false;
    }
    let head = String::from_utf8_lossy(&raw);
    validate_base_http_head(&head, host, expected_statuses)
}

struct StrategyAttemptOutcome {
    probe: StrategyProbeResult,
    l7_root_cause: Option<BlockRootCause>,
    http_status: Option<u16>,
    retry_after: Option<String>,
    strategy: DesyncStrategy,
}

#[allow(clippy::too_many_arguments)]
async fn probe_single_strategy(
    ip: IpAddr,
    port: u16,
    host: String,
    compat: LocalCompatProfile,
    strategy: DesyncStrategy,
    do_body_probe: bool,
    do_ws_upgrade: bool,
    l7_spec: Option<L7ProbeSpec>,
    ws_request_path: Option<String>,
    ws_target_hdr: Option<String>,
    timeout: Duration,
    sem: Arc<Semaphore>,
    protector: SharedProtector,
) -> StrategyAttemptOutcome {
    let sname = strategy_name(strategy).to_string();
    let _permit = sem.acquire().await.ok();
    let started = Instant::now();
    let mss = strategy_tcp_mss(strategy, &compat);
    let win_clamp = strategy_tcp_window_clamp(strategy);
    let tcp = match connect_tcp_protected_with_opts(
        SocketAddr::new(ip, port),
        timeout,
        protector.as_ref(),
        true,
        mss,
        win_clamp,
    )
    .await
    {
        Ok(s) => s,
        Err(e) => {
            return StrategyAttemptOutcome {
                probe: StrategyProbeResult {
                    strategy: sname,
                    ok: false,
                    tls_rtt_ms: None,
                    body_ok: None,
                    error: Some(e.to_string()),
                },
                l7_root_cause: None,
                http_status: None,
                retry_after: None,
                strategy,
            };
        }
    };
    let tls_profile = TlsClientProfile {
        alpn_http11: do_ws_upgrade || host.eq_ignore_ascii_case(crate::gateway::HOST),
        ..TlsClientProfile::default()
    };
    let wrapped = DesyncFirstWriteStream::with_strategy(tcp, compat, strategy);
    match connect_tls_stream(wrapped, &host, &tls_profile, timeout).await {
        Ok(mut tls) => {
            let tls_ms = started.elapsed().as_millis() as u32;
            let mut body_ok = None;
            let mut l7_root_cause = None;
            let mut http_status = None;
            let mut retry_after = None;
            let mut l7_ok = true;
            let mut err_msg = None;

            if let Some(ref l7) = l7_spec {
                let l7_out =
                    probe_tls_http_l7(&mut tls, &host, l7, Duration::from_millis(2200)).await;
                http_status = l7_out.http_status;
                retry_after = l7_out.retry_after;
                if l7.check_body_20kb {
                    body_ok = Some(
                        !l7_out.stalled_16k
                            && l7_out.root_cause != BlockRootCause::PathDpi16kThrottle,
                    );
                }
                if !l7_out.ok {
                    l7_ok = false;
                    l7_root_cause = Some(l7_out.root_cause);
                    err_msg = Some(l7_out.detail);
                }
            } else if do_body_probe {
                let (ok, _) =
                    probe_tls_body_20kb(&mut tls, &host, Duration::from_millis(2200)).await;
                body_ok = Some(ok);
                if !ok {
                    err_msg = Some("16-20 KB body stalled".to_string());
                }
            }

            let mut ws_ok = true;
            if do_ws_upgrade {
                let path = ws_request_path.as_deref().unwrap_or("/apiws");
                let dc_id = if host.to_ascii_lowercase().starts_with("kws4")
                    || host.to_ascii_lowercase().starts_with("zws4")
                    || host.eq_ignore_ascii_case("vesta.web.telegram.org")
                    || host.eq_ignore_ascii_case("vesta-1.web.telegram.org")
                    || ws_target_hdr
                        .as_deref()
                        .is_some_and(|t| t.to_ascii_lowercase().starts_with("kws4"))
                {
                    4u8
                } else {
                    2u8
                };
                if let Err(e) = probe_telegram_ws_e2e_over_stream(
                    &mut tls,
                    &host,
                    path,
                    ws_target_hdr.as_deref(),
                    dc_id,
                    timeout,
                )
                .await
                {
                    ws_ok = false;
                    err_msg = Some(format!("WS+MTProto check failed ({e})"));
                }
            }
            let full_ok = body_ok.unwrap_or(true) && l7_ok && ws_ok;
            StrategyAttemptOutcome {
                probe: StrategyProbeResult {
                    strategy: sname,
                    ok: full_ok,
                    tls_rtt_ms: Some(tls_ms),
                    body_ok,
                    error: if full_ok { None } else { err_msg },
                },
                l7_root_cause,
                http_status,
                retry_after,
                strategy,
            }
        }
        Err(e) => StrategyAttemptOutcome {
            probe: StrategyProbeResult {
                strategy: sname,
                ok: false,
                tls_rtt_ms: None,
                body_ok: None,
                error: Some(e.to_string()),
            },
            l7_root_cause: None,
            http_status: None,
            retry_after: None,
            strategy,
        },
    }
}

fn strategy_order_rank(name: &str) -> usize {
    match name {
        "raw_split" => 0,
        "raw_oob" => 1,
        "split1_oob_sni" => 2,
        "split1_disorder_sni" => 3,
        "disorder1_tlsrec_sni" => 4,
        "split" => 5,
        "mss_split" => 6,
        "raw_multisplit" => 7,
        "raw_disorder" => 8,
        "host_fake_split" => 9,
        "fake_ttl3_tlsrec_oob" => 10,
        "fake_ttl_tlsrec" => 11,
        "fake_ttl_oob" => 12,
        "multi_disorder_sni" => 13,
        "winclamp_mss_disorder" => 14,
        "oob_pos1" => 15,
        "hybrid_mss_oob" => 16,
        "hybrid_tlsrec_oob" => 17,
        "ttl2_disorder_mss" => 18,
        "oob_multisplit" => 19,
        "sni_micro_ladder" => 20,
        "tlsrec_ver_fuzz" => 21,
        "ttl3_disorder_oob" => 22,
        "hybrid_disorder_tlsrec" => 23,
        "hybrid_winclamp_oob" => 24,
        "disoob" | "dis_oob" => 25,
        "disorder" => 26,
        "oob" => 27,
        "early_two" => 28,
        "early_four" => 29,
        "early_name" => 30,
        "early_two_paced" => 31,
        "early_four_paced" => 32,
        "early_name_paced" => 33,
        "early_two_hold" => 34,
        "early_name_hold" => 35,
        "tlsrec_micro_16" => 36,
        "tlsrec_micro_sni_oob" => 37,
        "disorder_sni_hold" => 38,
        "fake_ttl_early_name" => 39,
        "early_two_oob" => 40,
        "tlsrec_micro_8" => 41,
        "tlsrec_rand_micro" => 42,
        "tlsrec_sni_split_hold" => 43,
        "fake_ttl_micro_sni" => 44,
        "stms_tiny_split" => 45,
        "disorder_early_two_oob" => 46,
        "http_host_micro_split" => 47,
        _ => 99,
    }
}

pub(crate) fn is_oob_strategy(name: &str) -> bool {
    matches!(
        name,
        "raw_oob"
            | "oob_pos1"
            | "oob"
            | "disoob"
            | "dis_oob"
            | "split1_oob_sni"
            | "fake_ttl_oob"
            | "fake_ttl3_tlsrec_oob"
            | "hybrid_tlsrec_oob"
            | "hybrid_mss_oob"
            | "oob_multisplit"
            | "ttl3_disorder_oob"
            | "hybrid_winclamp_oob"
            | "tlsrec_micro_sni_oob"
            | "early_two_oob"
            | "disorder_early_two_oob"
    )
}

pub(crate) fn is_strategy_penalized(
    penalized: &BTreeMap<String, Vec<String>>,
    category: &str,
    strat_name: &str,
) -> bool {
    let cand_mode = parse_desync_strategy_name(strat_name).map(strategy_to_desync_mode);
    let matches_list = |list: &[String]| {
        list.iter().any(|entry| {
            if entry.eq_ignore_ascii_case(strat_name) {
                return true;
            }
            if let Some(m) = cand_mode {
                parse_desync_strategy_name(entry.as_str()).map(strategy_to_desync_mode) == Some(m)
            } else {
                false
            }
        })
    };
    let child_role_match = !category.is_empty()
        && category != "*"
        && !category.contains('.')
        && penalized.iter().any(|(k, l)| {
            k.strip_prefix(category)
                .is_some_and(|rest| rest.starts_with('.'))
                && matches_list(l)
        });
    penalized.get(category).is_some_and(|l| matches_list(l))
        || child_role_match
        || category
            .split_once('.')
            .and_then(|(service, _)| penalized.get(service))
            .is_some_and(|l| matches_list(l))
        || penalized.get("*").is_some_and(|l| matches_list(l))
}

/// Orders Wave 2 candidates so unfailed strategy families run before families that already
/// failed in Wave 1 or appear in `penalized`, keeping individually penalized strategies last.
fn order_wave2_by_family_health(
    candidates: &[DesyncStrategy],
    wave1_results: &[StrategyProbeResult],
    penalized: &BTreeMap<String, Vec<String>>,
    scope: &str,
) -> Vec<DesyncStrategy> {
    let mut family_failures: HashMap<StrategyFamily, usize> = HashMap::new();
    for res in wave1_results {
        if !res.ok {
            if let Some(strat) = parse_desync_strategy_name(&res.strategy) {
                *family_failures.entry(strategy_family(strat)).or_insert(0) += 1;
            }
        }
    }
    for &strat in WAVE1_STRATEGIES.iter().chain(candidates.iter()) {
        if is_strategy_penalized(penalized, scope, strategy_name(strat)) {
            *family_failures.entry(strategy_family(strat)).or_insert(0) += 2;
        }
    }

    let mut clean: Vec<(usize, usize, DesyncStrategy)> = candidates
        .iter()
        .copied()
        .enumerate()
        .filter(|(_, s)| !is_strategy_penalized(penalized, scope, strategy_name(*s)))
        .map(|(orig_idx, s)| {
            let score = family_failures
                .get(&strategy_family(s))
                .copied()
                .unwrap_or(0);
            (score, orig_idx, s)
        })
        .collect();
    clean.sort_by_key(|(score, orig_idx, _)| (*score, *orig_idx));

    let mut ordered: Vec<DesyncStrategy> = clean.into_iter().map(|(_, _, s)| s).collect();
    for &s in WAVE1_STRATEGIES.iter().chain(candidates.iter()) {
        if is_strategy_penalized(penalized, scope, strategy_name(s)) && !ordered.contains(&s) {
            ordered.push(s);
        }
    }
    ordered
}

pub(crate) fn effective_rank_score_ms(name: &str, rtt_ms: u32, penalized: bool) -> u64 {
    let oob_bias = if is_oob_strategy(name) { 120 } else { 0 };
    let pen = if penalized { 5000 } else { 0 };
    u64::from(rtt_ms) + oob_bias + pen
}

fn pick_best_from_results_with_penalty(
    results: &[StrategyProbeResult],
    penalized: &BTreeMap<String, Vec<String>>,
    category: &str,
) -> Option<String> {
    results
        .iter()
        .filter(|r| r.ok)
        .min_by_key(|r| {
            let is_pen = is_strategy_penalized(penalized, category, &r.strategy);
            (
                is_pen,
                effective_rank_score_ms(&r.strategy, r.tls_rtt_ms.unwrap_or(5000), is_pen),
                strategy_order_rank(&r.strategy),
            )
        })
        .map(|r| r.strategy.clone())
}

#[cfg(test)]
fn pick_best_from_results(results: &[StrategyProbeResult]) -> Option<String> {
    pick_best_from_results_with_penalty(results, &BTreeMap::new(), "")
}

#[allow(dead_code)]
fn select_strategies_for_mode(
    mode: AvailabilityDiagMode,
    _configured: TcpDesyncMode,
) -> Vec<DesyncStrategy> {
    if mode == AvailabilityDiagMode::Full {
        let mut all = Vec::with_capacity(WAVE1_STRATEGIES.len() + WAVE2_STRATEGIES.len());
        all.extend_from_slice(&WAVE1_STRATEGIES);
        all.extend_from_slice(&WAVE2_STRATEGIES);
        all
    } else {
        WAVE1_STRATEGIES.to_vec()
    }
}

/// Builds an interleaved `(ip, domain)` endpoint list ordered by priority `(tier, rtt_ms)` so
/// primary host checks iterate up to 3 distinct verified WS gateway IPs before trying alt domains.
pub(crate) fn build_interleaved_ws_endpoints(
    mut reachable: Vec<(u8, u32, IpAddr)>,
    primary: &str,
    alt: &str,
    planet: &str,
) -> Vec<(IpAddr, String)> {
    reachable.sort_by_key(|(tier, rtt, _)| (*tier, *rtt));
    let mut top_ips: Vec<IpAddr> = Vec::with_capacity(3);
    for (_, _, ip) in reachable {
        if !top_ips.contains(&ip) {
            top_ips.push(ip);
            if top_ips.len() >= 3 {
                break;
            }
        }
    }
    let mut endpoints = Vec::with_capacity(top_ips.len() * 3);
    for &ip in &top_ips {
        endpoints.push((ip, primary.to_string()));
    }
    for &ip in &top_ips {
        endpoints.push((ip, alt.to_string()));
    }
    for &ip in top_ips.iter().take(2) {
        endpoints.push((ip, planet.to_string()));
    }
    endpoints
}

/// Discovers up to 3 TCP-443 reachable verified Telegram WebSocket gateway endpoints `(ip, domain)` across
/// user overrides, proven `*.web.telegram.org` gateways, and DoH A/AAAA records (excluding raw MTProto test DCs).
async fn discover_telegram_ws_endpoints(
    spec: &DynTargetSpec,
    doh_list: &[WorkingDoh],
    compat: &LocalCompatProfile,
    sem: &Arc<Semaphore>,
    protector: SharedProtector,
) -> Vec<(IpAddr, String)> {
    let dc_id: u8 = if spec.id.contains('4') { 4 } else { 2 };
    let primary_host = if spec.host.contains("web.telegram.org") {
        spec.host.clone()
    } else {
        format!("kws{dc_id}.web.telegram.org")
    };
    let alt_host = format!("zws{dc_id}.web.telegram.org");
    let planet_host = match dc_id {
        4 => "vesta.web.telegram.org".to_string(),
        _ => "venus.web.telegram.org".to_string(),
    };

    let mut tiered_ips: Vec<(u8, IpAddr)> = Vec::with_capacity(16);
    let mut push_ip = |tier: u8, ip: IpAddr| {
        if let Some(existing) = tiered_ips
            .iter_mut()
            .find(|(_, existing_ip)| *existing_ip == ip)
        {
            existing.0 = existing.0.min(tier);
        } else {
            tiered_ips.push((tier, ip));
        }
    };

    if let Some(custom) = compat
        .telegram_dc_ips
        .get(&dc_id)
        .and_then(|s| s.trim().parse::<IpAddr>().ok())
    {
        push_ip(0, custom);
    }
    push_ip(0, IpAddr::V4(TELEGRAM_WS_PRIMARY_GATEWAY_IP));

    for gw_ip in [
        IpAddr::V4(Ipv4Addr::new(149, 154, 167, 99)),
        IpAddr::V4(Ipv4Addr::new(149, 154, 167, 41)),
        IpAddr::V4(Ipv4Addr::new(149, 154, 175, 205)),
        IpAddr::V4(Ipv4Addr::new(149, 154, 174, 100)),
        IpAddr::V4(Ipv4Addr::new(149, 154, 170, 100)),
        IpAddr::V4(Ipv4Addr::new(91, 108, 56, 130)),
        IpAddr::V4(Ipv4Addr::new(149, 154, 167, 222)),
        IpAddr::V4(Ipv4Addr::new(149, 154, 167, 223)),
        IpAddr::V6(Ipv6Addr::new(
            0x2001, 0x067c, 0x04e8, 0xf002, 0, 0, 0, 0x000a,
        )),
        IpAddr::V6(Ipv6Addr::new(
            0x2001, 0x067c, 0x04e8, 0xf004, 0, 0, 0, 0x000a,
        )),
    ] {
        push_ip(1, gw_ip);
    }

    if !doh_list.is_empty() {
        let doh_fut1 = resolve_via_doh_ips(
            &primary_host,
            doh_list,
            Duration::from_millis(1200),
            &protector,
        );
        let doh_fut2 =
            resolve_via_doh_ips(&alt_host, doh_list, Duration::from_millis(1200), &protector);
        let doh_fut3 = resolve_via_doh_ips(
            &planet_host,
            doh_list,
            Duration::from_millis(1200),
            &protector,
        );
        let doh_fut4 = resolve_via_doh_ips(
            "web.telegram.org",
            doh_list,
            Duration::from_millis(1200),
            &protector,
        );
        let ((ips1, _), (ips2, _), (ips3, _), (ips4, _)) =
            tokio::join!(doh_fut1, doh_fut2, doh_fut3, doh_fut4);
        for ip in ips1.into_iter().chain(ips2).chain(ips3).chain(ips4) {
            push_ip(1, ip);
        }
    }

    let mut tcp_set = JoinSet::new();
    for (tier, ip) in tiered_ips {
        let prot = Arc::clone(&protector);
        let sem_c = Arc::clone(sem);
        tcp_set.spawn(async move {
            let _permit = sem_c.acquire().await.ok();
            let started = Instant::now();
            let res = connect_tcp_protected(
                SocketAddr::new(ip, 443),
                Duration::from_millis(2400),
                prot.as_ref(),
                true,
            )
            .await;
            (tier, ip, res.is_ok(), started.elapsed().as_millis() as u32)
        });
    }

    let mut reachable: Vec<(u8, u32, IpAddr)> = Vec::new();
    while let Some(res) = tcp_set.join_next().await {
        if let Ok((tier, ip, true, rtt)) = res {
            reachable.push((tier, rtt, ip));
        }
    }

    build_interleaved_ws_endpoints(reachable, &primary_host, &alt_host, &planet_host)
}

async fn probe_telegram_alt_ports(
    sem: &Arc<Semaphore>,
    protector: SharedProtector,
) -> Option<(IpAddr, u16, u32)> {
    const ALT_IPS: &[IpAddr] = &[
        IpAddr::V4(Ipv4Addr::new(149, 154, 175, 50)),
        IpAddr::V4(Ipv4Addr::new(149, 154, 167, 50)),
        IpAddr::V4(Ipv4Addr::new(149, 154, 167, 51)),
        IpAddr::V4(Ipv4Addr::new(149, 154, 167, 91)),
        IpAddr::V4(Ipv4Addr::new(149, 154, 175, 100)),
        IpAddr::V4(Ipv4Addr::new(91, 108, 56, 100)),
        IpAddr::V4(Ipv4Addr::new(91, 108, 4, 5)),
        IpAddr::V4(Ipv4Addr::new(95, 161, 76, 100)),
        IpAddr::V6(Ipv6Addr::new(
            0x2001, 0x0b28, 0xf23d, 0xf001, 0, 0, 0, 0x000a,
        )),
        IpAddr::V6(Ipv6Addr::new(
            0x2001, 0x067c, 0x04e8, 0xf002, 0, 0, 0, 0x000a,
        )),
        IpAddr::V6(Ipv6Addr::new(
            0x2001, 0x0b28, 0xf23d, 0xf003, 0, 0, 0, 0x000a,
        )),
        IpAddr::V6(Ipv6Addr::new(
            0x2001, 0x067c, 0x04e8, 0xf004, 0, 0, 0, 0x000a,
        )),
        IpAddr::V6(Ipv6Addr::new(
            0x2001, 0x0b28, 0xf23f, 0xf005, 0, 0, 0, 0x000a,
        )),
    ];
    let mut set = JoinSet::new();
    for &ip in ALT_IPS {
        let ports: &[u16] = if ip.is_ipv6() {
            &[443, 5222, 80]
        } else {
            &[5222, 80]
        };
        let dc_id = telegram_ip_to_dc(ip).map(|(dc, _)| dc).unwrap_or(2);
        for &port in ports {
            let prot = Arc::clone(&protector);
            let sem_c = Arc::clone(sem);
            set.spawn(async move {
                let _permit = sem_c.acquire().await.ok();
                let started = Instant::now();
                let ok = match connect_tcp_protected(
                    SocketAddr::new(ip, port),
                    Duration::from_millis(1900),
                    prot.as_ref(),
                    true,
                )
                .await
                {
                    Ok(mut tcp) => {
                        verify_mtproto_over_tcp(&mut tcp, dc_id, Duration::from_millis(1800))
                            .await
                            .is_ok()
                    }
                    Err(_) => false,
                };
                (ip, port, ok, started.elapsed().as_millis() as u32)
            });
        }
    }
    let mut best: Option<(IpAddr, u16, u32)> = None;
    while let Some(res) = set.join_next().await {
        if let Ok((ip, port, true, rtt)) = res {
            if best.is_none_or(|(_, _, brtt)| rtt < brtt) {
                best = Some((ip, port, rtt));
            }
        }
    }
    best
}

struct DirectStageOutcome {
    report: ServiceTargetReport,
    resolved_ip: Option<IpAddr>,
    alt_ips: Vec<IpAddr>,
    ws_endpoints: Vec<(IpAddr, String)>,
    needs_desync: bool,
    needs_geo_ip_bypass: bool,
    combo_desync: Option<DesyncStrategy>,
    outer_desync: Option<DesyncStrategy>,
    edge_ip_override: Option<IpAddr>,
    used_cf_edge: bool,
    port_override: Option<u16>,
    ws_request_path: Option<String>,
    ws_target_hdr: Option<String>,
}

fn emit_stage_progress(
    sink: &Option<DiagProgressSink>,
    stage: &str,
    progress_pct: u8,
    started: Instant,
    strategy: Option<&str>,
    detail: Option<&str>,
) {
    if let Some(cb) = sink {
        cb(DiagProgressEvent {
            event: "diag_progress".to_string(),
            stage: stage.to_string(),
            progress_pct: progress_pct.min(100),
            elapsed_ms: started.elapsed().as_millis() as u32,
            category: None,
            target_id: None,
            target_label: None,
            status: Some("probing".to_string()),
            strategy: strategy.map(str::to_string),
            rtt_ms: None,
            detail: detail.map(str::to_string),
            profile_id: None,
            root_cause: None,
        });
    }
}

fn root_cause_token(rc: BlockRootCause) -> &'static str {
    match rc {
        BlockRootCause::None => "none",
        BlockRootCause::DnsPoisoned => "dns_poisoned",
        BlockRootCause::PathDpiTls => "path_dpi_tls",
        BlockRootCause::PathDpi16kThrottle => "path_dpi_16k_throttle",
        BlockRootCause::PathIpBlocked => "path_ip_blocked",
        BlockRootCause::PathCertMitm => "path_cert_mitm",
        BlockRootCause::ServiceGeoBlocked => "service_geo_blocked",
        BlockRootCause::ServiceWafChallenge => "service_waf_challenge",
        BlockRootCause::BothPathAndService => "both_path_and_service",
        BlockRootCause::ServiceOutage => "service_outage",
        BlockRootCause::ServiceRateLimited => "service_rate_limited",
        BlockRootCause::ServiceAccessDenied => "service_access_denied",
        BlockRootCause::Inconclusive => "inconclusive",
        BlockRootCause::NetworkOffline => "network_offline",
    }
}

fn emit_target_progress(
    sink: &Option<DiagProgressSink>,
    stage: &str,
    progress_pct: u8,
    started: Instant,
    spec: &DynTargetSpec,
    status: &str,
    report: &ServiceTargetReport,
) {
    if let Some(cb) = sink {
        let best_rtt = report
            .best_desync
            .as_ref()
            .and_then(|b| {
                report
                    .strategies
                    .iter()
                    .find(|r| &r.strategy == b)
                    .and_then(|r| r.tls_rtt_ms)
            })
            .or(report.tls_rtt_ms)
            .or(report.tcp_rtt_ms);
        cb(DiagProgressEvent {
            event: "diag_progress".to_string(),
            stage: stage.to_string(),
            progress_pct: progress_pct.min(100),
            elapsed_ms: started.elapsed().as_millis() as u32,
            category: Some(spec.category.clone()),
            target_id: Some(spec.id.clone()),
            target_label: Some(spec.label.clone()),
            status: Some(status.to_string()),
            strategy: report.best_desync.clone(),
            rtt_ms: best_rtt,
            detail: report.detail.clone(),
            profile_id: spec.profile_id.clone(),
            root_cause: Some(root_cause_token(report.root_cause).to_string()),
        });
    }
}

#[allow(clippy::too_many_arguments)]
async fn probe_telegram_ws_relay_direct(
    spec: &DynTargetSpec,
    relay_raw: &str,
    doh_list: &[WorkingDoh],
    compat: &LocalCompatProfile,
    dns_timeout: Duration,
    tcp_timeout: Duration,
    tls_timeout: Duration,
    protector: SharedProtector,
) -> Option<DirectStageOutcome> {
    let relay = parse_telegram_ws_relay_url(relay_raw)?;
    let mut relay_ips: Vec<IpAddr> = Vec::with_capacity(8);
    let mut dns_ms = None;
    if let Ok(ip) = relay.host.parse::<IpAddr>() {
        if !bootfi_model::is_private_or_lan_ip(ip) || crate::wss_relay::allow_test_loopback(ip) {
            relay_ips.push(ip);
        }
    } else {
        if !doh_list.is_empty() {
            let (doh_ips, ms) =
                resolve_via_doh_ips(&relay.host, doh_list, dns_timeout, &protector).await;
            dns_ms = ms;
            for ip in doh_ips {
                if !relay_ips.contains(&ip) {
                    relay_ips.push(ip);
                }
            }
        }
        if relay_ips.is_empty() {
            let (sys_ip, ms, _) =
                resolve_target_ip(&relay.host, relay.port, doh_list, dns_timeout, &protector).await;
            if dns_ms.is_none() {
                dns_ms = ms;
            }
            if let Some(ip) = sys_ip {
                relay_ips.push(ip);
            }
        }
        for edge_ip in cloudflare_relay_edge_fallbacks(&relay.host, &relay_ips) {
            if !relay_ips.contains(&edge_ip) {
                relay_ips.push(edge_ip);
            }
        }
    }
    if relay_ips.is_empty() {
        return None;
    }

    let relay_path = build_ws_relay_request_path(&relay.base_path, &spec.host);
    let tls_profile = TlsClientProfile {
        alpn_http11: true,
        ..TlsClientProfile::default()
    };
    let mut tcp_reachable_ips: Vec<(IpAddr, u32)> = Vec::new();

    let dc_id: u8 = if spec.id.contains('4') { 4 } else { 2 };
    for &ip in relay_ips.iter().take(4) {
        let tcp_started = Instant::now();
        let Ok(tcp) = connect_tcp_protected(
            SocketAddr::new(ip, relay.port),
            tcp_timeout.max(Duration::from_millis(2000)),
            protector.as_ref(),
            true,
        )
        .await
        else {
            continue;
        };
        let tcp_rtt = tcp_started.elapsed().as_millis() as u32;
        tcp_reachable_ips.push((ip, tcp_rtt));

        if relay.use_tls {
            let tls_started = Instant::now();
            if let Ok(mut tls) =
                connect_tls_stream(tcp, &relay.host, &tls_profile, tls_timeout).await
            {
                let tls_ms = tls_started.elapsed().as_millis() as u32;
                if probe_telegram_ws_e2e_over_stream(
                    &mut tls,
                    &relay.host,
                    &relay_path,
                    Some(&spec.host),
                    dc_id,
                    tls_timeout,
                )
                .await
                .is_ok()
                {
                    return Some(DirectStageOutcome {
                        report: ServiceTargetReport {
                            id: spec.id.to_string(),
                            category: spec.category.to_string(),
                            label: spec.label.to_string(),
                            host: relay.host.clone(),
                            port: relay.port,
                            status: ServiceCheckStatus::OkDirect,
                            resolved_ip: Some(ip.to_string()),
                            dns_ms,
                            dns_hijacked: false,
                            tcp_ok: true,
                            tcp_rtt_ms: Some(tcp_rtt),
                            tls_ok: Some(true),
                            tls_rtt_ms: Some(tls_ms),
                            retry_after: None,
                            http_status: None,
                            http_dpi_redirect: false,
                            body_probe_kb: None,
                            quic_ok: None,
                            quic_rtt_ms: None,
                            quic_probes: Vec::new(),
                            best_desync: Some("ws_relay".to_string()),
                            strategies: Vec::new(),
                            detail: Some(format!("WS Relay 101 + MTProto OK ({})", relay.host)),
                            profile_id: spec.profile_id.clone(),
                            service_id: spec.service_id.clone(),
                            root_cause: BlockRootCause::PathIpBlocked,
                            winning_method: Some(DomainStrategyMethod::TelegramWs),
                            smart_dns_id: None,
                            backup_smart_dns_id: None,
                            proxy_node_id: None,
                            lock_diagnosis: None,
                        },
                        resolved_ip: Some(ip),
                        alt_ips: Vec::new(),
                        ws_endpoints: vec![(ip, relay.host)],
                        needs_desync: false,
                        needs_geo_ip_bypass: false,
                        combo_desync: None,
                        port_override: Some(relay.port),
                        ws_request_path: Some(relay_path),
                        ws_target_hdr: Some(spec.host.clone()),
                        outer_desync: None,
                        edge_ip_override: None,
                        used_cf_edge: false,
                    });
                }
            }
            continue;
        }

        // Plain ws:// relay (e.g. port 80) + HTTP Host split fallback
        let mut plain = tcp;
        if probe_telegram_ws_e2e_over_stream(
            &mut plain,
            &relay.host,
            &relay_path,
            Some(&spec.host),
            dc_id,
            tls_timeout,
        )
        .await
        .is_ok()
        {
            return Some(DirectStageOutcome {
                report: ServiceTargetReport {
                    id: spec.id.to_string(),
                    category: spec.category.to_string(),
                    label: spec.label.to_string(),
                    host: relay.host.clone(),
                    port: relay.port,
                    status: ServiceCheckStatus::OkWithDesync,
                    resolved_ip: Some(ip.to_string()),
                    dns_ms,
                    dns_hijacked: false,
                    tcp_ok: true,
                    tcp_rtt_ms: Some(tcp_rtt),
                    tls_ok: None,
                    tls_rtt_ms: Some(tcp_rtt),
                    retry_after: None,
                    http_status: None,
                    http_dpi_redirect: false,
                    body_probe_kb: None,
                    quic_ok: None,
                    quic_rtt_ms: None,
                    quic_probes: Vec::new(),
                    best_desync: Some("ws_relay_http".to_string()),
                    strategies: Vec::new(),
                    detail: Some(format!(
                        "Plain WS Relay 101 + MTProto OK ({}:{})",
                        relay.host, relay.port
                    )),
                    profile_id: spec.profile_id.clone(),
                    service_id: spec.service_id.clone(),
                    root_cause: BlockRootCause::PathIpBlocked,
                    winning_method: Some(DomainStrategyMethod::TelegramWs),
                    smart_dns_id: None,
                    backup_smart_dns_id: None,
                    proxy_node_id: None,
                    lock_diagnosis: None,
                },
                resolved_ip: Some(ip),
                alt_ips: Vec::new(),
                ws_endpoints: vec![(ip, relay.host)],
                needs_desync: false,
                needs_geo_ip_bypass: false,
                combo_desync: None,
                port_override: Some(relay.port),
                ws_request_path: Some(relay_path),
                ws_target_hdr: Some(spec.host.clone()),
                outer_desync: None,
                edge_ip_override: None,
                used_cf_edge: false,
            });
        }

        if let Ok(tcp2) = connect_tcp_protected(
            SocketAddr::new(ip, relay.port),
            tcp_timeout.max(Duration::from_millis(2000)),
            protector.as_ref(),
            true,
        )
        .await
        {
            let mut relay_compat = compat.clone();
            relay_compat.http_host_mix = true;
            let mut wrapped = DesyncFirstWriteStream::with_strategy(
                tcp2,
                relay_compat,
                DesyncStrategy::RawSplitSni,
            );
            if probe_telegram_ws_e2e_over_stream(
                &mut wrapped,
                &relay.host,
                &relay_path,
                Some(&spec.host),
                dc_id,
                tls_timeout,
            )
            .await
            .is_ok()
            {
                return Some(DirectStageOutcome {
                    report: ServiceTargetReport {
                        id: spec.id.to_string(),
                        category: spec.category.to_string(),
                        label: spec.label.to_string(),
                        host: relay.host.clone(),
                        port: relay.port,
                        status: ServiceCheckStatus::OkWithDesync,
                        resolved_ip: Some(ip.to_string()),
                        dns_ms,
                        dns_hijacked: false,
                        tcp_ok: true,
                        tcp_rtt_ms: Some(tcp_rtt),
                        tls_ok: None,
                        tls_rtt_ms: Some(tcp_rtt),
                        retry_after: None,
                        http_status: None,
                        http_dpi_redirect: false,
                        body_probe_kb: None,
                        quic_ok: None,
                        quic_rtt_ms: None,
                        quic_probes: Vec::new(),
                        best_desync: Some("ws_relay_http".to_string()),
                        strategies: Vec::new(),
                        detail: Some(format!(
                            "Split HTTP WS Relay 101 + MTProto OK ({}:{})",
                            relay.host, relay.port
                        )),
                        profile_id: spec.profile_id.clone(),
                        service_id: spec.service_id.clone(),
                        root_cause: BlockRootCause::PathIpBlocked,
                        winning_method: Some(DomainStrategyMethod::TelegramWs),
                        smart_dns_id: None,
                        backup_smart_dns_id: None,
                        proxy_node_id: None,
                        lock_diagnosis: None,
                    },
                    resolved_ip: Some(ip),
                    alt_ips: Vec::new(),
                    ws_endpoints: vec![(ip, relay.host)],
                    needs_desync: false,
                    needs_geo_ip_bypass: false,
                    combo_desync: None,
                    port_override: Some(relay.port),
                    ws_request_path: Some(relay_path),
                    ws_target_hdr: Some(spec.host.clone()),
                    outer_desync: None,
                    edge_ip_override: None,
                    used_cf_edge: false,
                });
            }
        }
    }

    if relay.use_tls && !tcp_reachable_ips.is_empty() {
        let (first_ip, first_rtt) = tcp_reachable_ips[0];
        let ws_eps = tcp_reachable_ips
            .into_iter()
            .take(3)
            .map(|(ip, _)| (ip, relay.host.clone()))
            .collect();
        return Some(DirectStageOutcome {
            report: ServiceTargetReport {
                id: spec.id.to_string(),
                category: spec.category.to_string(),
                label: spec.label.to_string(),
                host: relay.host.clone(),
                port: relay.port,
                status: ServiceCheckStatus::DpiTlsBlock,
                resolved_ip: Some(first_ip.to_string()),
                dns_ms,
                dns_hijacked: false,
                tcp_ok: true,
                tcp_rtt_ms: Some(first_rtt),
                tls_ok: Some(false),
                tls_rtt_ms: None,
                retry_after: None,
                http_status: None,
                http_dpi_redirect: false,
                body_probe_kb: None,
                quic_ok: None,
                quic_rtt_ms: None,
                quic_probes: Vec::new(),
                best_desync: None,
                strategies: Vec::new(),
                detail: Some(format!("WS Relay TLS DPI on {}", relay.host)),
                profile_id: spec.profile_id.clone(),
                service_id: spec.service_id.clone(),
                root_cause: BlockRootCause::PathDpiTls,
                winning_method: None,
                smart_dns_id: None,
                backup_smart_dns_id: None,
                proxy_node_id: None,
                lock_diagnosis: None,
            },
            resolved_ip: Some(first_ip),
            alt_ips: Vec::new(),
            ws_endpoints: ws_eps,
            needs_desync: true,
            needs_geo_ip_bypass: false,
            combo_desync: None,
            port_override: Some(relay.port),
            ws_request_path: Some(relay_path),
            ws_target_hdr: Some(spec.host.clone()),
            outer_desync: None,
            edge_ip_override: None,
            used_cf_edge: false,
        });
    }
    None
}

async fn probe_telegram_cf_proxy_direct(
    spec: &DynTargetSpec,
    compat: &LocalCompatProfile,
    penalized: &BTreeMap<String, Vec<String>>,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Option<DirectStageOutcome> {
    if !compat.telegram_cf_proxy_enabled {
        return None;
    }
    let dc_id: u8 = if spec.id == "telegram_ws4"
        || spec.host.to_ascii_lowercase().starts_with("kws4")
        || spec.host.to_ascii_lowercase().starts_with("zws4")
    {
        4
    } else {
        2
    };
    let tg_role = if dc_id == 4 {
        "telegram.dc4.chat"
    } else {
        "telegram.dc2.chat"
    };
    let skip_ws80 = is_strategy_penalized(penalized, tg_role, "cf_ws80");
    let tls_profile = TlsClientProfile {
        classical_curves_only: true,
        alpn_http11: true,
        ..TlsClientProfile::default()
    };
    let hit =
        probe_cf_proxy_for_dc_filtered(dc_id, compat, &tls_profile, timeout, protector, skip_ws80)
            .await?;
    let strat_label = match hit.strategy {
        Some(s) => format!("cf_ws{}+{}", hit.port, strategy_name(s)),
        None => format!("cf_ws{}", hit.port),
    };
    let transport_tag = if hit.use_tls {
        format!("WSS/{}", hit.port)
    } else {
        format!("WS/{}", hit.port)
    };
    Some(DirectStageOutcome {
        report: ServiceTargetReport {
            id: spec.id.to_string(),
            category: spec.category.to_string(),
            label: spec.label.to_string(),
            host: hit.host.clone(),
            port: hit.port,
            status: ServiceCheckStatus::OkWithDesync,
            resolved_ip: Some(hit.edge_ip.to_string()),
            dns_ms: None,
            dns_hijacked: false,
            tcp_ok: true,
            tcp_rtt_ms: Some(hit.rtt_ms),
            tls_ok: if hit.use_tls { Some(true) } else { None },
            tls_rtt_ms: Some(hit.rtt_ms),
            retry_after: None,
            http_status: None,
            http_dpi_redirect: false,
            body_probe_kb: None,
            quic_ok: None,
            quic_rtt_ms: None,
            quic_probes: Vec::new(),
            best_desync: Some(strat_label),
            strategies: Vec::new(),
            detail: Some(format!(
                "CF Proxy {} 101 + MTProto OK ({} @ {})",
                transport_tag, hit.domain, hit.edge_ip
            )),
            profile_id: spec.profile_id.clone(),
            service_id: spec.service_id.clone(),
            root_cause: BlockRootCause::PathIpBlocked,
            winning_method: Some(DomainStrategyMethod::TelegramWs),
            smart_dns_id: None,
            backup_smart_dns_id: None,
            proxy_node_id: None,
            lock_diagnosis: None,
        },
        resolved_ip: Some(hit.edge_ip),
        alt_ips: Vec::new(),
        ws_endpoints: Vec::new(),
        needs_desync: false,
        needs_geo_ip_bypass: false,
        combo_desync: None,
        port_override: Some(hit.port),
        ws_request_path: None,
        ws_target_hdr: None,
        outer_desync: None,
        edge_ip_override: None,
        used_cf_edge: false,
    })
}

struct DirectTlsL7Result {
    retry_after: Option<String>,
    direct_tls_ok: bool,
    tls_rtt_ms: Option<u32>,
    http_status: Option<u16>,
    http_dpi_redirect: bool,
    body_probe_kb: Option<u32>,
    body_ok: bool,
    cert_mitm: bool,
    direct_err: Option<String>,
    l7_root_cause: BlockRootCause,
}

async fn probe_direct_tls_and_l7(
    tcp_stream: tokio::net::TcpStream,
    spec: &DynTargetSpec,
    tls_timeout: Duration,
) -> DirectTlsL7Result {
    let tls_profile = TlsClientProfile {
        alpn_http11: spec.host.eq_ignore_ascii_case(crate::gateway::HOST),
        ..TlsClientProfile::default()
    };
    let tls_started = Instant::now();
    let tls_res = connect_tls_stream(tcp_stream, &spec.host, &tls_profile, tls_timeout).await;

    let mut direct_tls_ok = false;
    let mut tls_rtt_ms = None;
    let mut http_status = None;
    let mut http_dpi_redirect = false;
    let mut body_probe_kb = None;
    let mut body_ok = true;
    let mut cert_mitm = false;
    let mut direct_err = None;
    let mut retry_after = None;
    let mut l7_root_cause = BlockRootCause::None;

    match tls_res {
        Ok(mut tls) => {
            direct_tls_ok = true;
            tls_rtt_ms = Some(tls_started.elapsed().as_millis() as u32);
            if let Some(ref l7_spec) = spec.l7_spec {
                let l7 =
                    probe_tls_http_l7(&mut tls, &spec.host, l7_spec, Duration::from_millis(2200))
                        .await;
                http_status = l7.http_status;
                retry_after = l7.retry_after;
                http_dpi_redirect = l7.http_dpi_redirect;
                body_probe_kb = Some(l7.body_kb);
                if !l7.ok {
                    body_ok = false;
                    l7_root_cause = l7.root_cause;
                    direct_err = Some(l7.detail);
                }
            } else if spec.check_body_probe {
                let (ok, kb) =
                    probe_tls_body_20kb(&mut tls, &spec.host, Duration::from_millis(2200)).await;
                body_ok = ok;
                body_probe_kb = Some(kb);
                if !ok {
                    l7_root_cause = if (15..=17).contains(&kb) {
                        BlockRootCause::PathDpi16kThrottle
                    } else {
                        BlockRootCause::Inconclusive
                    };
                    direct_err = Some(format!("Incomplete body after {kb} KB"));
                }
            }
        }
        Err(TransportError::TlsCert(msg)) => {
            cert_mitm = true;
            l7_root_cause = BlockRootCause::PathCertMitm;
            direct_err = Some(format!("TLS certificate mismatch/MITM ({msg})"));
        }
        Err(e) => {
            l7_root_cause = BlockRootCause::Inconclusive;
            direct_err = Some(format!("TLS handshake failed ({e})"));
        }
    }

    DirectTlsL7Result {
        retry_after,
        direct_tls_ok,
        tls_rtt_ms,
        http_status,
        http_dpi_redirect,
        body_probe_kb,
        body_ok,
        cert_mitm,
        direct_err,
        l7_root_cause,
    }
}

type CheckedPath = (IpAddr, Option<u32>, DirectTlsL7Result);

fn is_decisive_direct_result(result: &DirectTlsL7Result) -> bool {
    result.cert_mitm
        || (result.direct_tls_ok && result.body_ok)
        || matches!(
            result.l7_root_cause,
            BlockRootCause::ServiceOutage
                | BlockRootCause::ServiceRateLimited
                | BlockRootCause::ServiceAccessDenied
                | BlockRootCause::ServiceGeoBlocked
                | BlockRootCause::ServiceWafChallenge
        )
        || matches!(result.http_status, Some(401 | 403 | 429 | 500..=599))
}

/// Race diagnostics only. Never replay a TUN request, and never retry a certificate or
/// application rejection as if it were a transport failure.
async fn select_checked_path(
    primary: impl std::future::Future<Output = CheckedPath>,
    backup: impl std::future::Future<Output = Option<CheckedPath>>,
) -> CheckedPath {
    tokio::pin!(primary, backup);
    tokio::select! {
        biased;
        first=&mut primary=>{
            if is_decisive_direct_result(&first.2) {
                return first;
            }
            backup.await.filter(|(_,_,r)|is_decisive_direct_result(r)).unwrap_or(first)
        },
        other=&mut backup=>{
            if let Some(winner)=other.filter(|(_,_,r)|is_decisive_direct_result(r)){winner}
            else{primary.await}
        },
    }
}

async fn race_tcp_connect_candidates(
    ips: &[IpAddr],
    port: u16,
    tcp_timeout: Duration,
    sem: &Arc<Semaphore>,
    protector: &SharedProtector,
) -> (
    Option<(IpAddr, tokio::net::TcpStream, u32)>,
    Option<TransportError>,
) {
    if ips.is_empty() {
        return (None, None);
    }
    if ips.len() == 1 {
        let cand_ip = ips[0];
        let permit = sem.acquire().await.ok();
        let started = Instant::now();
        let res = connect_tcp_protected(
            SocketAddr::new(cand_ip, port),
            tcp_timeout,
            protector.as_ref(),
            true,
        )
        .await;
        drop(permit);
        return match res {
            Ok(s) => (
                Some((cand_ip, s, started.elapsed().as_millis() as u32)),
                None,
            ),
            Err(e) => (None, Some(e)),
        };
    }

    let mut last_err = None;
    for chunk in ips.chunks(3) {
        let mut set = JoinSet::new();
        for (rank, &cand_ip) in chunk.iter().enumerate() {
            let sem_c = Arc::clone(sem);
            let prot_c = Arc::clone(protector);
            set.spawn(async move {
                if rank != 0 {
                    tokio::time::sleep(Duration::from_millis(if rank == 1 { 100 } else { 250 }))
                        .await;
                }
                let _permit = sem_c.acquire().await.ok();
                let started = Instant::now();
                let res = connect_tcp_protected(
                    SocketAddr::new(cand_ip, port),
                    tcp_timeout,
                    prot_c.as_ref(),
                    true,
                )
                .await;
                (cand_ip, res, started.elapsed().as_millis() as u32)
            });
        }
        while let Some(joined) = set.join_next().await {
            if let Ok((cand_ip, res, rtt)) = joined {
                match res {
                    Ok(s) => {
                        set.abort_all();
                        return (Some((cand_ip, s, rtt)), last_err);
                    }
                    Err(e) => last_err = Some(e),
                }
            }
        }
    }
    (None, last_err)
}

#[allow(clippy::too_many_arguments)]
async fn probe_target_direct_stage(
    spec: DynTargetSpec,
    mode: AvailabilityDiagMode,
    base_internet_ok: bool,
    doh_list: Vec<WorkingDoh>,
    compat: LocalCompatProfile,
    penalized: BTreeMap<String, Vec<String>>,
    sem: Arc<Semaphore>,
    protector: SharedProtector,
) -> DirectStageOutcome {
    let dns_timeout = Duration::from_millis(if mode == AvailabilityDiagMode::Quick {
        1000
    } else {
        1200
    });
    let tcp_timeout = Duration::from_millis(if mode == AvailabilityDiagMode::Quick {
        1800
    } else {
        2200
    });
    let tls_timeout = Duration::from_millis(if mode == AvailabilityDiagMode::Quick {
        1800
    } else {
        2100
    });

    if spec.check_ws_upgrade {
        let ws_endpoints =
            discover_telegram_ws_endpoints(&spec, &doh_list, &compat, &sem, Arc::clone(&protector))
                .await;
        let primary_ip = ws_endpoints
            .first()
            .map(|(ip, _)| *ip)
            .or_else(|| spec.fixed_ip.map(|o| IpAddr::V4(Ipv4Addr::from(o))));
        let ip_str = primary_ip.map(|ip| ip.to_string());

        if ws_endpoints.is_empty() {
            if base_internet_ok {
                if let Some(ref relay_url) = compat.telegram_ws_relay_url {
                    if let Some(relay_outcome) = probe_telegram_ws_relay_direct(
                        &spec,
                        relay_url,
                        &doh_list,
                        &compat,
                        dns_timeout,
                        tcp_timeout,
                        tls_timeout,
                        Arc::clone(&protector),
                    )
                    .await
                    {
                        return relay_outcome;
                    }
                }
                if let Some(cf_outcome) = probe_telegram_cf_proxy_direct(
                    &spec,
                    &compat,
                    &penalized,
                    tls_timeout,
                    protector.as_ref(),
                )
                .await
                {
                    return cf_outcome;
                }
                if let Some((alt_ip, alt_port, alt_rtt)) =
                    probe_telegram_alt_ports(&sem, Arc::clone(&protector)).await
                {
                    let strat = format!("mtproto_port_{alt_port}");
                    return DirectStageOutcome {
                        report: ServiceTargetReport {
                            id: spec.id.clone(),
                            category: spec.category.clone(),
                            label: spec.label.clone(),
                            host: spec.host.clone(),
                            port: alt_port,
                            status: ServiceCheckStatus::OkWithDesync,
                            resolved_ip: Some(alt_ip.to_string()),
                            dns_ms: None,
                            dns_hijacked: false,
                            tcp_ok: true,
                            tcp_rtt_ms: Some(alt_rtt),
                            tls_ok: None,
                            tls_rtt_ms: None,
                            retry_after: None,
                            http_status: None,
                            http_dpi_redirect: false,
                            body_probe_kb: None,
                            quic_ok: None,
                            quic_rtt_ms: None,
                            quic_probes: Vec::new(),
                            best_desync: Some(strat),
                            strategies: Vec::new(),
                            detail: Some(format!(
                                "TCP 443 blocked; Telegram MTProto port {alt_port} reachable ({alt_ip})"
                            )),
                            profile_id: spec.profile_id.clone(),
                            service_id: spec.service_id.clone(),
                            root_cause: BlockRootCause::PathIpBlocked,
                            winning_method: Some(DomainStrategyMethod::TelegramWs),
                            smart_dns_id: None,
                            backup_smart_dns_id: None,
                            proxy_node_id: None,
            lock_diagnosis: None,
                        },
                        resolved_ip: Some(alt_ip),
                        alt_ips: Vec::new(),
                        ws_endpoints,
                        needs_desync: false,
                        needs_geo_ip_bypass: false,
                        combo_desync: None,
                        port_override: Some(alt_port),
                        ws_request_path: None,
                        ws_target_hdr: None,
        outer_desync: None,
        edge_ip_override: None,
        used_cf_edge: false,
                    };
                }
            }
            let status = if base_internet_ok {
                ServiceCheckStatus::IpTcpBlocked
            } else {
                ServiceCheckStatus::NetworkOffline
            };
            return DirectStageOutcome {
                report: ServiceTargetReport {
                    id: spec.id.clone(),
                    category: spec.category.clone(),
                    label: spec.label.clone(),
                    host: spec.host.clone(),
                    port: spec.port,
                    status,
                    resolved_ip: ip_str,
                    dns_ms: None,
                    dns_hijacked: false,
                    tcp_ok: false,
                    tcp_rtt_ms: None,
                    tls_ok: Some(false),
                    tls_rtt_ms: None,
                    retry_after: None,
                    http_status: None,
                    http_dpi_redirect: false,
                    body_probe_kb: None,
                    quic_ok: None,
                    quic_rtt_ms: None,
                    quic_probes: Vec::new(),
                    best_desync: None,
                    strategies: Vec::new(),
                    detail: Some(
                        "Carrier IP-blocked all Telegram DC subnets (443/5222/80) — set Telegram WS Relay (CF Worker) or external node"
                            .to_string(),
                    ),
                    profile_id: spec.profile_id.clone(),
                    service_id: spec.service_id.clone(),
                    root_cause: if base_internet_ok {
                        BlockRootCause::PathIpBlocked
                    } else {
                        BlockRootCause::NetworkOffline
                    },
                    winning_method: None,
                    smart_dns_id: None,
                    backup_smart_dns_id: None,
                    proxy_node_id: None,
            lock_diagnosis: None,
                },
                resolved_ip: None,
                alt_ips: Vec::new(),
                ws_endpoints,
                needs_desync: false,
                needs_geo_ip_bypass: base_internet_ok,
                combo_desync: None,
                port_override: None,
                ws_request_path: None,
                ws_target_hdr: None,
        outer_desync: None,
        edge_ip_override: None,
        used_cf_edge: false,
            };
        }

        let ws_tls_profile = TlsClientProfile {
            alpn_http11: true,
            ..TlsClientProfile::default()
        };
        let mut tested_ips: Vec<IpAddr> = Vec::with_capacity(3);
        let mut direct_err = None;
        let mut tcp_rtt_ms = None;
        let mut tcp_ok = false;

        for (test_ip, test_host) in &ws_endpoints {
            if tested_ips.contains(test_ip) {
                continue;
            }
            tested_ips.push(*test_ip);
            let tcp_started = Instant::now();
            if let Ok(tcp) = connect_tcp_protected(
                SocketAddr::new(*test_ip, spec.port),
                tcp_timeout,
                protector.as_ref(),
                true,
            )
            .await
            {
                tcp_ok = true;
                tcp_rtt_ms = Some(tcp_started.elapsed().as_millis() as u32);
                let tls_started = Instant::now();
                match connect_tls_stream(tcp, test_host, &ws_tls_profile, tls_timeout).await {
                    Ok(mut tls) => {
                        let tls_ms = tls_started.elapsed().as_millis() as u32;
                        let dc_id = if spec.id == "telegram_ws4"
                            || test_host.to_ascii_lowercase().starts_with("kws4")
                            || test_host.to_ascii_lowercase().starts_with("zws4")
                        {
                            4u8
                        } else {
                            2u8
                        };
                        if let Err(e) = probe_telegram_ws_e2e_over_stream(
                            &mut tls,
                            test_host,
                            "/apiws",
                            None,
                            dc_id,
                            tls_timeout,
                        )
                        .await
                        {
                            direct_err = Some(format!("WS+MTProto check failed ({e})"));
                        } else {
                            return DirectStageOutcome {
                                report: ServiceTargetReport {
                                    id: spec.id.clone(),
                                    category: spec.category.clone(),
                                    label: spec.label.clone(),
                                    host: test_host.clone(),
                                    port: spec.port,
                                    status: ServiceCheckStatus::OkDirect,
                                    resolved_ip: Some(test_ip.to_string()),
                                    dns_ms: None,
                                    dns_hijacked: false,
                                    tcp_ok: true,
                                    tcp_rtt_ms,
                                    tls_ok: Some(true),
                                    tls_rtt_ms: Some(tls_ms),
                                    retry_after: None,
                                    http_status: None,
                                    http_dpi_redirect: false,
                                    body_probe_kb: None,
                                    quic_ok: None,
                                    quic_rtt_ms: None,
                                    quic_probes: Vec::new(),
                                    best_desync: None,
                                    strategies: Vec::new(),
                                    detail: Some("WS 101 + MTProto resPQ OK".to_string()),
                                    profile_id: spec.profile_id.clone(),
                                    service_id: spec.service_id.clone(),
                                    root_cause: BlockRootCause::None,
                                    winning_method: Some(DomainStrategyMethod::Direct),
                                    smart_dns_id: None,
                                    backup_smart_dns_id: None,
                                    proxy_node_id: None,
                                    lock_diagnosis: None,
                                },
                                resolved_ip: Some(*test_ip),
                                alt_ips: Vec::new(),
                                ws_endpoints,
                                needs_desync: false,
                                needs_geo_ip_bypass: false,
                                combo_desync: None,
                                port_override: None,
                                ws_request_path: None,
                                ws_target_hdr: None,
                                outer_desync: None,
                                edge_ip_override: None,
                                used_cf_edge: false,
                            };
                        }
                    }
                    Err(e @ crate::error::TransportError::TlsCert(_)) => {
                        return DirectStageOutcome {
                            report: ServiceTargetReport {
                                id: spec.id.clone(),
                                category: spec.category.clone(),
                                label: spec.label.clone(),
                                host: test_host.clone(),
                                port: spec.port,
                                status: ServiceCheckStatus::CertMitm,
                                resolved_ip: Some(test_ip.to_string()),
                                dns_ms: None,
                                dns_hijacked: false,
                                tcp_ok: true,
                                tcp_rtt_ms,
                                tls_ok: Some(false),
                                tls_rtt_ms: None,
                                retry_after: None,
                                http_status: None,
                                http_dpi_redirect: false,
                                body_probe_kb: None,
                                quic_ok: None,
                                quic_rtt_ms: None,
                                quic_probes: Vec::new(),
                                best_desync: None,
                                strategies: Vec::new(),
                                detail: Some(format!("TLS certificate verification failed ({e})")),
                                profile_id: spec.profile_id.clone(),
                                service_id: spec.service_id.clone(),
                                root_cause: BlockRootCause::PathCertMitm,
                                winning_method: None,
                                smart_dns_id: None,
                                backup_smart_dns_id: None,
                                proxy_node_id: None,
                                lock_diagnosis: None,
                            },
                            resolved_ip: Some(*test_ip),
                            alt_ips: Vec::new(),
                            ws_endpoints,
                            needs_desync: false,
                            needs_geo_ip_bypass: false,
                            combo_desync: None,
                            port_override: None,
                            ws_request_path: None,
                            ws_target_hdr: None,
                            outer_desync: None,
                            edge_ip_override: None,
                            used_cf_edge: false,
                        };
                    }
                    Err(e) => direct_err = Some(format!("TLS handshake failed ({e})")),
                }
            }
            if tested_ips.len() >= 3 {
                break;
            }
        }

        return DirectStageOutcome {
            report: ServiceTargetReport {
                id: spec.id.clone(),
                category: spec.category.clone(),
                label: spec.label.clone(),
                host: spec.host.clone(),
                port: spec.port,
                status: ServiceCheckStatus::DpiTlsBlock,
                resolved_ip: ip_str,
                dns_ms: None,
                dns_hijacked: false,
                tcp_ok,
                tcp_rtt_ms,
                tls_ok: Some(false),
                tls_rtt_ms: None,
                retry_after: None,
                http_status: None,
                http_dpi_redirect: false,
                body_probe_kb: None,
                quic_ok: None,
                quic_rtt_ms: None,
                quic_probes: Vec::new(),
                best_desync: None,
                strategies: Vec::new(),
                detail: direct_err,
                profile_id: spec.profile_id.clone(),
                service_id: spec.service_id.clone(),
                root_cause: BlockRootCause::PathDpiTls,
                winning_method: None,
                smart_dns_id: None,
                backup_smart_dns_id: None,
                proxy_node_id: None,
                lock_diagnosis: None,
            },
            resolved_ip: primary_ip,
            alt_ips: Vec::new(),
            ws_endpoints,
            needs_desync: true,
            needs_geo_ip_bypass: false,
            combo_desync: None,
            port_override: None,
            ws_request_path: None,
            ws_target_hdr: None,
            outer_desync: None,
            edge_ip_override: None,
            used_cf_edge: false,
        };
    }

    let is_full = mode == AvailabilityDiagMode::Full;
    let mut supports_quic = true;
    let (resolved_ips, dns_ms, dns_hijacked) = if let Some(octets) = spec.fixed_ip {
        (vec![IpAddr::V4(Ipv4Addr::from(octets))], None, false)
    } else {
        let started = Instant::now();
        let hints = async {
            if is_full && spec.is_tls && spec.port == 443 {
                discover_binding(&spec.host, doh_list.first()?, dns_timeout, &protector).await
            } else {
                None
            }
        };
        let ((mut ips, ms, hijacked), binding) = tokio::join!(
            resolve_target_ips(&spec.host, spec.port, &doh_list, dns_timeout, &protector),
            hints
        );
        let binding = binding.filter(|b| started.elapsed().as_secs() < u64::from(b.ttl));
        let hints = binding
            .as_ref()
            .filter(|b| b.http11)
            .map(|b| b.ips.as_slice())
            .unwrap_or_default();
        supports_quic = binding.as_ref().is_none_or(|b| {
            b.h3 && (b.target.is_empty()
                || b.target == spec.host
                || b.ips.iter().any(|ip| ips.contains(ip)))
        });
        prioritize_paths(&mut ips, hints);
        (ips, ms, hijacked)
    };

    let Some(first_ip) = resolved_ips.first().copied() else {
        let status = if !base_internet_ok && doh_list.is_empty() {
            ServiceCheckStatus::NetworkOffline
        } else {
            ServiceCheckStatus::DnsBlocked
        };
        let rc = if status == ServiceCheckStatus::NetworkOffline {
            BlockRootCause::NetworkOffline
        } else {
            if dns_hijacked {
                BlockRootCause::DnsPoisoned
            } else {
                BlockRootCause::Inconclusive
            }
        };
        return DirectStageOutcome {
            report: ServiceTargetReport {
                id: spec.id.clone(),
                category: spec.category.clone(),
                label: spec.label.clone(),
                host: spec.host.clone(),
                port: spec.port,
                status,
                resolved_ip: None,
                dns_ms,
                dns_hijacked,
                tcp_ok: false,
                tcp_rtt_ms: None,
                tls_ok: if spec.is_tls { Some(false) } else { None },
                tls_rtt_ms: None,
                retry_after: None,
                http_status: None,
                http_dpi_redirect: false,
                body_probe_kb: None,
                quic_ok: None,
                quic_rtt_ms: None,
                quic_probes: Vec::new(),
                best_desync: None,
                strategies: Vec::new(),
                detail: Some(if dns_hijacked {
                    "DNS returned private/hijacked IP".to_string()
                } else {
                    "DNS lookup failed or timed out".to_string()
                }),
                profile_id: spec.profile_id.clone(),
                service_id: spec.service_id.clone(),
                root_cause: rc,
                winning_method: None,
                smart_dns_id: None,
                backup_smart_dns_id: None,
                proxy_node_id: None,
                lock_diagnosis: None,
            },
            resolved_ip: None,
            alt_ips: Vec::new(),
            ws_endpoints: Vec::new(),
            needs_desync: false,
            needs_geo_ip_bypass: base_internet_ok,
            combo_desync: None,
            port_override: None,
            ws_request_path: None,
            ws_target_hdr: None,
            outer_desync: None,
            edge_ip_override: None,
            used_cf_edge: false,
        };
    };

    let first_ip_str = first_ip.to_string();

    let (mut tcp_connected, mut last_tcp_err) =
        race_tcp_connect_candidates(&resolved_ips, spec.port, tcp_timeout, &sem, &protector).await;

    if tcp_connected.is_none() && resolved_ips.len() == 1 && base_internet_ok {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let cand_ip = resolved_ips[0];
        let permit = sem.acquire().await.ok();
        let tcp_started = Instant::now();
        let tcp_res = connect_tcp_protected(
            SocketAddr::new(cand_ip, spec.port),
            tcp_timeout,
            protector.as_ref(),
            true,
        )
        .await;
        drop(permit);
        match tcp_res {
            Ok(s) => {
                tcp_connected = Some((cand_ip, s, tcp_started.elapsed().as_millis() as u32));
            }
            Err(e) => {
                last_tcp_err = Some(e);
            }
        }
    }

    let mut used_gfe_fallback = false;
    let mut used_wa_vip_fallback = false;
    let mut used_cf_edge_fallback = false;
    let mut used_wa_chat_fallback = false;
    let mut selected_port_override: Option<u16> = None;
    if tcp_connected.is_none() && spec.port == 443 {
        let doh_tuples: Vec<(SocketAddr, &str, &str)> =
            doh_list.iter().map(|d| (d.addr, d.host, d.path)).collect();
        if is_google_gfe_eligible_host(&spec.host) {
            if let Some(gfe_ip) = discover_reachable_google_gfe_ip(
                first_ip,
                443,
                &doh_tuples,
                tcp_timeout,
                Arc::clone(&protector),
            )
            .await
            {
                let permit = sem.acquire().await.ok();
                let tcp_started = Instant::now();
                let tcp_res = connect_tcp_protected(
                    SocketAddr::new(gfe_ip, 443),
                    tcp_timeout,
                    protector.as_ref(),
                    true,
                )
                .await;
                drop(permit);
                match tcp_res {
                    Ok(s) => {
                        used_gfe_fallback = true;
                        tcp_connected = Some((gfe_ip, s, tcp_started.elapsed().as_millis() as u32));
                    }
                    Err(e) => {
                        last_tcp_err = Some(e);
                    }
                }
            }
        } else if is_whatsapp_mmx_eligible_host(&spec.host) {
            if let Some(wa_ip) = discover_reachable_whatsapp_vip_ip(
                &resolved_ips,
                443,
                &doh_tuples,
                tcp_timeout,
                Arc::clone(&protector),
            )
            .await
            {
                let permit = sem.acquire().await.ok();
                let tcp_started = Instant::now();
                let tcp_res = connect_tcp_protected(
                    SocketAddr::new(wa_ip, 443),
                    tcp_timeout,
                    protector.as_ref(),
                    true,
                )
                .await;
                drop(permit);
                match tcp_res {
                    Ok(s) => {
                        used_wa_vip_fallback = true;
                        tcp_connected = Some((wa_ip, s, tcp_started.elapsed().as_millis() as u32));
                    }
                    Err(e) => {
                        last_tcp_err = Some(e);
                    }
                }
            }
        } else if is_cloudflare_discord_eligible_host(&spec.host) {
            let cf_edges = discover_reachable_cloudflare_edge(
                Some(first_ip),
                &CLOUDFLARE_ALT_HTTPS_PORTS,
                tcp_timeout,
                Arc::clone(&protector),
            )
            .await;
            for edge in cf_edges.into_iter().take(3) {
                let permit = sem.acquire().await.ok();
                let tcp_started = Instant::now();
                let tcp_res =
                    connect_tcp_protected(edge, tcp_timeout, protector.as_ref(), true).await;
                drop(permit);
                match tcp_res {
                    Ok(s) => {
                        used_cf_edge_fallback = true;
                        selected_port_override = (edge.port() != spec.port).then_some(edge.port());
                        tcp_connected =
                            Some((edge.ip(), s, tcp_started.elapsed().as_millis() as u32));
                        break;
                    }
                    Err(e) => {
                        last_tcp_err = Some(e);
                    }
                }
            }
        } else if is_whatsapp_chat_host(&spec.host) {
            for addr in whatsapp_chat_fallback_addrs(first_ip, spec.port)
                .into_iter()
                .take(4)
            {
                let permit = sem.acquire().await.ok();
                let tcp_started = Instant::now();
                let tcp_res =
                    connect_tcp_protected(addr, tcp_timeout, protector.as_ref(), true).await;
                drop(permit);
                match tcp_res {
                    Ok(s) => {
                        used_wa_chat_fallback = true;
                        selected_port_override = (addr.port() != spec.port).then_some(addr.port());
                        tcp_connected =
                            Some((addr.ip(), s, tcp_started.elapsed().as_millis() as u32));
                        break;
                    }
                    Err(e) => {
                        last_tcp_err = Some(e);
                    }
                }
            }
        }
    }

    let probe_quic = is_full
        && spec.is_tls
        && spec.check_quic
        && !compat.block_quic_443
        && spec.port == 443
        && supports_quic;
    let probe_quic_on_tcp_block =
        is_full && spec.is_tls && spec.check_quic && spec.port == 443 && supports_quic;
    let (ip, ip_str, tcp_stream, tcp_rtt_ms) = match tcp_connected {
        Some((cand_ip, s, rtt)) => (cand_ip, cand_ip.to_string(), s, Some(rtt)),
        None => {
            let quic_probes = if probe_quic_on_tcp_block && base_internet_ok {
                crate::quic_probe::compare(&spec.host, first_ip, protector.as_ref()).await
            } else {
                Vec::new()
            };
            let quic_rtt_ms = quic_probes.iter().filter_map(|p| p.verified_ms).min();
            let status = if base_internet_ok {
                ServiceCheckStatus::IpTcpBlocked
            } else {
                ServiceCheckStatus::NetworkOffline
            };
            let rc = if base_internet_ok {
                BlockRootCause::Inconclusive
            } else {
                BlockRootCause::NetworkOffline
            };
            let detail = match last_tcp_err {
                Some(e) => format!("TCP port {} unreachable ({e})", spec.port),
                None => format!("TCP port {} unreachable", spec.port),
            };
            return DirectStageOutcome {
                report: ServiceTargetReport {
                    id: spec.id.clone(),
                    category: spec.category.clone(),
                    label: spec.label.clone(),
                    host: spec.host.clone(),
                    port: spec.port,
                    status,
                    resolved_ip: Some(first_ip_str),
                    dns_ms,
                    dns_hijacked,
                    tcp_ok: false,
                    tcp_rtt_ms: None,
                    tls_ok: if spec.is_tls { Some(false) } else { None },
                    tls_rtt_ms: None,
                    retry_after: None,
                    http_status: None,
                    http_dpi_redirect: false,
                    body_probe_kb: None,
                    quic_ok: quic_rtt_ms.map(|_| true),
                    quic_rtt_ms,
                    quic_probes,
                    best_desync: None,
                    strategies: Vec::new(),
                    detail: Some(detail),
                    profile_id: spec.profile_id.clone(),
                    service_id: spec.service_id.clone(),
                    root_cause: rc,
                    winning_method: None,
                    smart_dns_id: None,
                    backup_smart_dns_id: None,
                    proxy_node_id: None,
                    lock_diagnosis: None,
                },
                resolved_ip: None,
                alt_ips: Vec::new(),
                ws_endpoints: Vec::new(),
                needs_desync: false,
                needs_geo_ip_bypass: base_internet_ok,
                combo_desync: None,
                port_override: None,
                ws_request_path: None,
                ws_target_hdr: None,
                outer_desync: None,
                edge_ip_override: None,
                used_cf_edge: false,
            };
        }
    };

    let (ip, ip_str, mut tcp_stream, tcp_rtt_ms) = (ip, ip_str, tcp_stream, tcp_rtt_ms);
    if !spec.is_tls {
        if spec.category == "telegram" || is_telegram_dc_ip(ip) {
            let dc_id = telegram_ip_to_dc(ip).map(|(dc, _)| dc).unwrap_or_else(|| {
                if spec.id.contains('4') {
                    4
                } else {
                    2
                }
            });
            match verify_mtproto_over_tcp(&mut tcp_stream, dc_id, tls_timeout).await {
                Ok(()) => {
                    return DirectStageOutcome {
                        report: ServiceTargetReport {
                            id: spec.id.clone(),
                            category: spec.category.clone(),
                            label: spec.label.clone(),
                            host: spec.host.clone(),
                            port: spec.port,
                            status: ServiceCheckStatus::OkDirect,
                            resolved_ip: Some(ip_str),
                            dns_ms,
                            dns_hijacked,
                            tcp_ok: true,
                            tcp_rtt_ms,
                            tls_ok: None,
                            tls_rtt_ms: None,
                            retry_after: None,
                            http_status: None,
                            http_dpi_redirect: false,
                            body_probe_kb: None,
                            quic_ok: None,
                            quic_rtt_ms: None,
                            quic_probes: Vec::new(),
                            best_desync: None,
                            strategies: Vec::new(),
                            detail: Some("MTProto resPQ OK".to_string()),
                            profile_id: spec.profile_id.clone(),
                            service_id: spec.service_id.clone(),
                            root_cause: BlockRootCause::None,
                            winning_method: Some(DomainStrategyMethod::Direct),
                            smart_dns_id: None,
                            backup_smart_dns_id: None,
                            proxy_node_id: None,
                            lock_diagnosis: None,
                        },
                        resolved_ip: Some(ip),
                        alt_ips: Vec::new(),
                        ws_endpoints: Vec::new(),
                        needs_desync: false,
                        needs_geo_ip_bypass: false,
                        combo_desync: None,
                        port_override: None,
                        ws_request_path: None,
                        ws_target_hdr: None,
                        outer_desync: None,
                        edge_ip_override: None,
                        used_cf_edge: false,
                    };
                }
                Err(e) => {
                    return DirectStageOutcome {
                        report: ServiceTargetReport {
                            id: spec.id.clone(),
                            category: spec.category.clone(),
                            label: spec.label.clone(),
                            host: spec.host.clone(),
                            port: spec.port,
                            status: ServiceCheckStatus::DpiTlsBlock,
                            resolved_ip: Some(ip_str),
                            dns_ms,
                            dns_hijacked,
                            tcp_ok: true,
                            tcp_rtt_ms,
                            tls_ok: Some(false),
                            tls_rtt_ms: None,
                            retry_after: None,
                            http_status: None,
                            http_dpi_redirect: false,
                            body_probe_kb: None,
                            quic_ok: None,
                            quic_rtt_ms: None,
                            quic_probes: Vec::new(),
                            best_desync: None,
                            strategies: Vec::new(),
                            detail: Some(format!(
                                "TCP connected but MTProto handshake failed ({e})"
                            )),
                            profile_id: spec.profile_id.clone(),
                            service_id: spec.service_id.clone(),
                            root_cause: BlockRootCause::PathDpiTls,
                            winning_method: None,
                            smart_dns_id: None,
                            backup_smart_dns_id: None,
                            proxy_node_id: None,
                            lock_diagnosis: None,
                        },
                        resolved_ip: None,
                        alt_ips: Vec::new(),
                        ws_endpoints: Vec::new(),
                        needs_desync: false,
                        needs_geo_ip_bypass: base_internet_ok,
                        combo_desync: None,
                        port_override: None,
                        ws_request_path: None,
                        ws_target_hdr: None,
                        outer_desync: None,
                        edge_ip_override: None,
                        used_cf_edge: false,
                    };
                }
            }
        }
        if spec.category == "whatsapp" || is_whatsapp_chat_host(&spec.host) {
            let first_noise_err =
                match verify_whatsapp_noise_over_tcp(&mut tcp_stream, tls_timeout).await {
                    Ok(()) => {
                        let detail = if used_wa_chat_fallback {
                            format!(
                                "WhatsApp Noise fallback OK ({}:{})",
                                ip,
                                selected_port_override.unwrap_or(spec.port)
                            )
                        } else {
                            "WhatsApp Noise ServerHello OK".to_string()
                        };
                        return DirectStageOutcome {
                            report: ServiceTargetReport {
                                id: spec.id.clone(),
                                category: spec.category.clone(),
                                label: spec.label.clone(),
                                host: spec.host.clone(),
                                port: spec.port,
                                status: ServiceCheckStatus::OkDirect,
                                resolved_ip: Some(ip_str),
                                dns_ms,
                                dns_hijacked,
                                tcp_ok: true,
                                tcp_rtt_ms,
                                tls_ok: None,
                                tls_rtt_ms: None,
                                retry_after: None,
                                http_status: None,
                                http_dpi_redirect: false,
                                body_probe_kb: None,
                                quic_ok: None,
                                quic_rtt_ms: None,
                                quic_probes: Vec::new(),
                                best_desync: None,
                                strategies: Vec::new(),
                                detail: Some(detail),
                                profile_id: spec.profile_id.clone(),
                                service_id: spec.service_id.clone(),
                                root_cause: BlockRootCause::None,
                                winning_method: Some(DomainStrategyMethod::Direct),
                                smart_dns_id: None,
                                backup_smart_dns_id: None,
                                proxy_node_id: None,
                                lock_diagnosis: None,
                            },
                            resolved_ip: Some(ip),
                            alt_ips: Vec::new(),
                            ws_endpoints: Vec::new(),
                            needs_desync: false,
                            needs_geo_ip_bypass: false,
                            combo_desync: None,
                            port_override: selected_port_override,
                            ws_request_path: None,
                            ws_target_hdr: None,
                            outer_desync: None,
                            edge_ip_override: None,
                            used_cf_edge: false,
                        };
                    }
                    Err(e) => e,
                };

            for addr in whatsapp_chat_fallback_addrs(ip, spec.port)
                .into_iter()
                .take(4)
            {
                let permit = sem.acquire().await.ok();
                let fb_started = Instant::now();
                let tcp_res =
                    connect_tcp_protected(addr, tcp_timeout, protector.as_ref(), true).await;
                drop(permit);
                if let Ok(mut fb_stream) = tcp_res {
                    let fb_rtt = fb_started.elapsed().as_millis() as u32;
                    if verify_whatsapp_noise_over_tcp(&mut fb_stream, tls_timeout)
                        .await
                        .is_ok()
                    {
                        let p_ov = (addr.port() != spec.port).then_some(addr.port());
                        return DirectStageOutcome {
                            report: ServiceTargetReport {
                                id: spec.id.clone(),
                                category: spec.category.clone(),
                                label: spec.label.clone(),
                                host: spec.host.clone(),
                                port: spec.port,
                                status: ServiceCheckStatus::OkDirect,
                                resolved_ip: Some(addr.ip().to_string()),
                                dns_ms,
                                dns_hijacked,
                                tcp_ok: true,
                                tcp_rtt_ms: Some(fb_rtt),
                                tls_ok: None,
                                tls_rtt_ms: None,
                                retry_after: None,
                                http_status: None,
                                http_dpi_redirect: false,
                                body_probe_kb: None,
                                quic_ok: None,
                                quic_rtt_ms: None,
                                quic_probes: Vec::new(),
                                best_desync: None,
                                strategies: Vec::new(),
                                detail: Some(format!(
                                    "WhatsApp Noise fallback OK ({}:{})",
                                    addr.ip(),
                                    addr.port()
                                )),
                                profile_id: spec.profile_id.clone(),
                                service_id: spec.service_id.clone(),
                                root_cause: BlockRootCause::None,
                                winning_method: Some(DomainStrategyMethod::Direct),
                                smart_dns_id: None,
                                backup_smart_dns_id: None,
                                proxy_node_id: None,
                                lock_diagnosis: None,
                            },
                            resolved_ip: Some(addr.ip()),
                            alt_ips: Vec::new(),
                            ws_endpoints: Vec::new(),
                            needs_desync: false,
                            needs_geo_ip_bypass: false,
                            combo_desync: None,
                            port_override: p_ov,
                            ws_request_path: None,
                            ws_target_hdr: None,
                            outer_desync: None,
                            edge_ip_override: None,
                            used_cf_edge: false,
                        };
                    }
                }
            }

            return DirectStageOutcome {
                report: ServiceTargetReport {
                    id: spec.id.clone(),
                    category: spec.category.clone(),
                    label: spec.label.clone(),
                    host: spec.host.clone(),
                    port: spec.port,
                    status: ServiceCheckStatus::DpiTlsBlock,
                    resolved_ip: Some(ip_str),
                    dns_ms,
                    dns_hijacked,
                    tcp_ok: true,
                    tcp_rtt_ms,
                    tls_ok: Some(false),
                    tls_rtt_ms: None,
                    retry_after: None,
                    http_status: None,
                    http_dpi_redirect: false,
                    body_probe_kb: None,
                    quic_ok: None,
                    quic_rtt_ms: None,
                    quic_probes: Vec::new(),
                    best_desync: None,
                    strategies: Vec::new(),
                    detail: Some(format!(
                        "TCP connected but WhatsApp Noise handshake failed ({first_noise_err})"
                    )),
                    profile_id: spec.profile_id.clone(),
                    service_id: spec.service_id.clone(),
                    root_cause: BlockRootCause::PathDpiTls,
                    winning_method: None,
                    smart_dns_id: None,
                    backup_smart_dns_id: None,
                    proxy_node_id: None,
                    lock_diagnosis: None,
                },
                resolved_ip: None,
                alt_ips: Vec::new(),
                ws_endpoints: Vec::new(),
                needs_desync: false,
                needs_geo_ip_bypass: base_internet_ok,
                combo_desync: None,
                port_override: None,
                ws_request_path: None,
                ws_target_hdr: None,
                outer_desync: None,
                edge_ip_override: None,
                used_cf_edge: false,
            };
        }
        return DirectStageOutcome {
            report: ServiceTargetReport {
                id: spec.id.clone(),
                category: spec.category.clone(),
                label: spec.label.clone(),
                host: spec.host.clone(),
                port: spec.port,
                status: ServiceCheckStatus::OkDirect,
                resolved_ip: Some(ip_str),
                dns_ms,
                dns_hijacked,
                tcp_ok: true,
                tcp_rtt_ms,
                tls_ok: None,
                tls_rtt_ms: None,
                retry_after: None,
                http_status: None,
                http_dpi_redirect: false,
                body_probe_kb: None,
                quic_ok: None,
                quic_rtt_ms: None,
                quic_probes: Vec::new(),
                best_desync: None,
                strategies: Vec::new(),
                detail: Some("TCP SYN-ACK OK".to_string()),
                profile_id: spec.profile_id.clone(),
                service_id: spec.service_id.clone(),
                root_cause: BlockRootCause::None,
                winning_method: Some(DomainStrategyMethod::Direct),
                smart_dns_id: None,
                backup_smart_dns_id: None,
                proxy_node_id: None,
                lock_diagnosis: None,
            },
            resolved_ip: Some(ip),
            alt_ips: Vec::new(),
            ws_endpoints: Vec::new(),
            needs_desync: false,
            needs_geo_ip_bypass: false,
            combo_desync: None,
            port_override: None,
            ws_request_path: None,
            ws_target_hdr: None,
            outer_desync: None,
            edge_ip_override: None,
            used_cf_edge: false,
        };
    }

    let primary = async {
        (
            ip,
            tcp_rtt_ms,
            probe_direct_tls_and_l7(tcp_stream, &spec, tls_timeout).await,
        )
    };
    let backup = async {
        if mode == AvailabilityDiagMode::VerifyOnly
            || used_gfe_fallback
            || used_wa_vip_fallback
            || used_cf_edge_fallback
            || used_wa_chat_fallback
        {
            return None;
        }
        let next = resolved_ips
            .iter()
            .copied()
            .filter(|addr| *addr != ip)
            .min_by_key(|addr| {
                (
                    addr.is_ipv4() == ip.is_ipv4(),
                    is_same_whatsapp_blocked_prefix(*addr, ip),
                )
            })?;
        tokio::time::sleep(Duration::from_millis(100)).await;
        let _permit = tokio::time::timeout(tcp_timeout, sem.acquire())
            .await
            .ok()?
            .ok()?;
        let start = Instant::now();
        let socket = connect_tcp_protected(
            SocketAddr::new(next, spec.port),
            tcp_timeout,
            protector.as_ref(),
            true,
        )
        .await
        .ok()?;
        let rtt = Some(start.elapsed().as_millis() as u32);
        Some((
            next,
            rtt,
            probe_direct_tls_and_l7(socket, &spec, tls_timeout).await,
        ))
    };
    let (ip, tcp_rtt_ms, tls_l7) = select_checked_path(primary, backup).await;
    let ip_str = ip.to_string();
    let alt_ips = resolved_ips
        .iter()
        .copied()
        .filter(|&candidate| candidate != ip)
        .take(3)
        .collect();
    let http_fut = async {
        if is_full && spec.check_http80 {
            probe_http80(
                ip,
                &spec.host,
                Duration::from_millis(1000),
                protector.as_ref(),
            )
            .await
        } else {
            (None, false)
        }
    };
    let quic_fut = async {
        if probe_quic && !tls_l7.cert_mitm {
            crate::quic_probe::compare(&spec.host, ip, protector.as_ref()).await
        } else {
            Vec::new()
        }
    };

    let ((mut http_status, mut http_dpi_redirect), quic_probes) = tokio::join!(http_fut, quic_fut);
    let quic_rtt_ms = quic_probes.iter().filter_map(|p| p.verified_ms).min();
    let quic_ok = quic_rtt_ms.map(|_| true);

    let direct_tls_ok = tls_l7.direct_tls_ok;
    let tls_rtt_ms = tls_l7.tls_rtt_ms;
    http_status = tls_l7.http_status.or(http_status);
    http_dpi_redirect = http_dpi_redirect || tls_l7.http_dpi_redirect;
    let body_probe_kb = tls_l7.body_probe_kb;
    let body_ok = tls_l7.body_ok;
    let cert_mitm = tls_l7.cert_mitm;
    let direct_err = tls_l7.direct_err;
    let l7_root_cause = tls_l7.l7_root_cause;

    if direct_tls_ok && body_ok {
        return DirectStageOutcome {
            report: ServiceTargetReport {
                id: spec.id.clone(),
                category: spec.category.clone(),
                label: spec.label.clone(),
                host: spec.host.clone(),
                port: selected_port_override.unwrap_or(spec.port),
                status: ServiceCheckStatus::OkDirect,
                resolved_ip: Some(ip_str),
                dns_ms,
                dns_hijacked,
                tcp_ok: true,
                tcp_rtt_ms,
                tls_ok: Some(true),
                tls_rtt_ms,
                retry_after: None,
                http_status,
                http_dpi_redirect,
                body_probe_kb,
                quic_ok,
                quic_rtt_ms,
                quic_probes,
                best_desync: None,
                strategies: Vec::new(),
                detail: Some(if used_gfe_fallback {
                    format!("GFE IP fallback OK ({ip})")
                } else if used_wa_vip_fallback {
                    format!("WhatsApp VIP fallback OK ({ip})")
                } else if used_cf_edge_fallback {
                    format!(
                        "CF edge fallback OK ({}:{})",
                        ip,
                        selected_port_override.unwrap_or(spec.port)
                    )
                } else if used_wa_chat_fallback {
                    format!(
                        "WhatsApp chat fallback OK ({}:{})",
                        ip,
                        selected_port_override.unwrap_or(spec.port)
                    )
                } else {
                    "Direct TLS + L7 OK".to_string()
                }),
                profile_id: spec.profile_id.clone(),
                service_id: spec.service_id.clone(),
                root_cause: BlockRootCause::None,
                winning_method: Some(DomainStrategyMethod::Direct),
                smart_dns_id: None,
                backup_smart_dns_id: None,
                proxy_node_id: None,
                lock_diagnosis: None,
            },
            resolved_ip: Some(ip),
            alt_ips,
            ws_endpoints: Vec::new(),
            needs_desync: false,
            needs_geo_ip_bypass: false,
            combo_desync: None,
            port_override: selected_port_override,
            ws_request_path: None,
            ws_target_hdr: None,
            outer_desync: None,
            edge_ip_override: None,
            used_cf_edge: false,
        };
    }

    if cert_mitm {
        return DirectStageOutcome {
            report: ServiceTargetReport {
                id: spec.id.clone(),
                category: spec.category.clone(),
                label: spec.label.clone(),
                host: spec.host.clone(),
                port: spec.port,
                status: ServiceCheckStatus::CertMitm,
                resolved_ip: Some(ip_str),
                dns_ms,
                dns_hijacked,
                tcp_ok: true,
                tcp_rtt_ms,
                tls_ok: Some(false),
                tls_rtt_ms: None,
                retry_after: None,
                http_status,
                http_dpi_redirect,
                body_probe_kb,
                quic_ok,
                quic_rtt_ms,
                quic_probes,
                best_desync: None,
                strategies: Vec::new(),
                detail: direct_err,
                profile_id: spec.profile_id.clone(),
                service_id: spec.service_id.clone(),
                root_cause: BlockRootCause::PathCertMitm,
                winning_method: None,
                smart_dns_id: None,
                backup_smart_dns_id: None,
                proxy_node_id: None,
                lock_diagnosis: None,
            },
            resolved_ip: None,
            alt_ips: Vec::new(),
            ws_endpoints: Vec::new(),
            needs_desync: false,
            needs_geo_ip_bypass: base_internet_ok,
            combo_desync: None,
            port_override: None,
            ws_request_path: None,
            ws_target_hdr: None,
            outer_desync: None,
            edge_ip_override: None,
            used_cf_edge: false,
        };
    }

    // An HTTP refusal is not a path failure. Do not retry other routes.
    if direct_tls_ok
        && matches!(
            l7_root_cause,
            BlockRootCause::ServiceOutage
                | BlockRootCause::ServiceRateLimited
                | BlockRootCause::ServiceAccessDenied
        )
    {
        return DirectStageOutcome {
            report: ServiceTargetReport {
                id: spec.id.clone(),
                category: spec.category.clone(),
                label: spec.label.clone(),
                host: spec.host.clone(),
                port: spec.port,
                status: ServiceCheckStatus::ServiceUnavailable,
                resolved_ip: Some(ip_str),
                dns_ms,
                dns_hijacked,
                tcp_ok: true,
                tcp_rtt_ms,
                tls_ok: Some(true),
                tls_rtt_ms,
                retry_after: tls_l7.retry_after,
                http_status,
                http_dpi_redirect,
                body_probe_kb,
                quic_ok,
                quic_rtt_ms,
                quic_probes,
                best_desync: None,
                strategies: Vec::new(),
                detail: direct_err,
                profile_id: spec.profile_id.clone(),
                service_id: spec.service_id.clone(),
                root_cause: l7_root_cause,
                winning_method: None,
                smart_dns_id: None,
                backup_smart_dns_id: None,
                proxy_node_id: None,
                lock_diagnosis: None,
            },
            resolved_ip: Some(ip),
            alt_ips: Vec::new(),
            ws_endpoints: Vec::new(),
            needs_desync: false,
            needs_geo_ip_bypass: false,
            combo_desync: None,
            port_override: None,
            ws_request_path: None,
            ws_target_hdr: None,
            outer_desync: None,
            edge_ip_override: None,
            used_cf_edge: false,
        };
    }

    // Pure L7 geo-block or WAF refusal (TLS succeeded cleanly, no DPI path block!) -> skip DPI desync!
    if direct_tls_ok
        && matches!(
            l7_root_cause,
            BlockRootCause::ServiceGeoBlocked | BlockRootCause::ServiceWafChallenge
        )
    {
        let status = if l7_root_cause == BlockRootCause::ServiceWafChallenge {
            ServiceCheckStatus::WafBlocked
        } else {
            ServiceCheckStatus::GeoBlocked
        };
        return DirectStageOutcome {
            report: ServiceTargetReport {
                id: spec.id.clone(),
                category: spec.category.clone(),
                label: spec.label.clone(),
                host: spec.host.clone(),
                port: spec.port,
                status,
                resolved_ip: Some(ip_str),
                dns_ms,
                dns_hijacked,
                tcp_ok: true,
                tcp_rtt_ms,
                tls_ok: Some(true),
                tls_rtt_ms,
                retry_after: None,
                http_status,
                http_dpi_redirect,
                body_probe_kb,
                quic_ok,
                quic_rtt_ms,
                quic_probes,
                best_desync: None,
                strategies: Vec::new(),
                detail: direct_err,
                profile_id: spec.profile_id.clone(),
                service_id: spec.service_id.clone(),
                root_cause: l7_root_cause,
                winning_method: None,
                smart_dns_id: None,
                backup_smart_dns_id: None,
                proxy_node_id: None,
                lock_diagnosis: None,
            },
            resolved_ip: Some(ip),
            alt_ips: Vec::new(),
            ws_endpoints: Vec::new(),
            needs_desync: false,
            needs_geo_ip_bypass: true,
            combo_desync: None,
            port_override: None,
            ws_request_path: None,
            ws_target_hdr: None,
            outer_desync: None,
            edge_ip_override: None,
            used_cf_edge: false,
        };
    }

    let status = if l7_root_cause == BlockRootCause::PathDpi16kThrottle {
        ServiceCheckStatus::DpiThrottle16k
    } else {
        ServiceCheckStatus::DpiTlsBlock
    };

    DirectStageOutcome {
        report: ServiceTargetReport {
            id: spec.id.clone(),
            category: spec.category.clone(),
            label: spec.label.clone(),
            host: spec.host.clone(),
            port: selected_port_override.unwrap_or(spec.port),
            status,
            resolved_ip: Some(ip_str),
            dns_ms,
            dns_hijacked,
            tcp_ok: true,
            tcp_rtt_ms,
            tls_ok: Some(direct_tls_ok),
            tls_rtt_ms,
            retry_after: None,
            http_status,
            http_dpi_redirect,
            body_probe_kb,
            quic_ok,
            quic_rtt_ms,
            quic_probes,
            best_desync: None,
            strategies: Vec::new(),
            detail: direct_err,
            profile_id: spec.profile_id.clone(),
            service_id: spec.service_id.clone(),
            root_cause: l7_root_cause,
            winning_method: None,
            smart_dns_id: None,
            backup_smart_dns_id: None,
            proxy_node_id: None,
            lock_diagnosis: None,
        },
        resolved_ip: Some(ip),
        alt_ips,
        ws_endpoints: Vec::new(),
        needs_desync: true,
        needs_geo_ip_bypass: false,
        combo_desync: None,
        port_override: selected_port_override,
        ws_request_path: None,
        ws_target_hdr: None,
        outer_desync: None,
        edge_ip_override: None,
        used_cf_edge: false,
    }
}

type WaveServiceResponse = (BlockRootCause, Option<u16>, Option<String>, String);

struct WaveExecutionResult {
    results: Vec<StrategyProbeResult>,
    endpoints: HashMap<String, (IpAddr, String)>,
    combo_geo_desync: Option<(DesyncStrategy, BlockRootCause, String)>,
    service_response: Option<WaveServiceResponse>,
}

fn apply_service_response_to_outcome(
    out: &mut DirectStageOutcome,
    rc: BlockRootCause,
    http_status: Option<u16>,
    retry_after: Option<String>,
    detail: String,
) {
    out.needs_desync = false;
    out.needs_geo_ip_bypass = false;
    out.report.status = ServiceCheckStatus::ServiceUnavailable;
    out.report.root_cause = rc;
    out.report.http_status = http_status;
    out.report.retry_after = retry_after;
    out.report.tls_ok = Some(true);
    out.report.detail = Some(detail);
}

fn apply_winning_measurement(
    report: &mut ServiceTargetReport,
    best: &str,
    endpoints: HashMap<String, (IpAddr, String)>,
) {
    report.tls_rtt_ms = report
        .strategies
        .iter()
        .filter(|s| s.ok && s.strategy == best)
        .filter_map(|s| s.tls_rtt_ms)
        .min();
    if report.tls_ok.is_some() && report.tls_rtt_ms.is_some() {
        report.tls_ok = Some(true);
    }
    if let Some((ip, host)) = endpoints.get(best) {
        report.resolved_ip = Some(ip.to_string());
        report.host.clone_from(host);
    }
}

/// Runs a single strategy wave (`WAVE1_STRATEGIES`, `WAVE2_STRATEGIES`, or Wave 0 hot winner)
/// for one DPI-blocked target with early exit on win or when L7 proves `BothPathAndService`.
#[allow(clippy::too_many_arguments)]
async fn run_target_strategy_wave(
    spec: DynTargetSpec,
    primary_ip: Option<IpAddr>,
    ws_endpoints: Vec<(IpAddr, String)>,
    port_override: Option<u16>,
    ws_request_path: Option<String>,
    ws_target_hdr: Option<String>,
    wave: &[DesyncStrategy],
    max_wins_needed: usize,
    wave_budget: Duration,
    tls_timeout: Duration,
    compat: LocalCompatProfile,
    sem: Arc<Semaphore>,
    protector: SharedProtector,
    cancel: Arc<AtomicBool>,
) -> WaveExecutionResult {
    let mut set = JoinSet::new();
    let endpoints: Vec<(IpAddr, String)> = if spec.check_ws_upgrade && !ws_endpoints.is_empty() {
        ws_endpoints.into_iter().take(3).collect()
    } else if let Some(ip) = primary_ip {
        vec![(ip, spec.host.clone())]
    } else {
        return WaveExecutionResult {
            results: Vec::new(),
            endpoints: HashMap::new(),
            combo_geo_desync: None,
            service_response: None,
        };
    };
    let target_port = port_override.unwrap_or(spec.port);

    let slots = Arc::new(Semaphore::new(4));
    for &strat in wave {
        if !compat.tls_record_split && crate::local_compat::strategy_uses_tls_record_split(strat) {
            continue;
        }
        for (ep_ip, ep_host) in &endpoints {
            let ip_copy = *ep_ip;
            let host_copy = ep_host.clone();
            let compat_copy = compat.clone();
            let sem_copy = Arc::clone(&sem);
            let prot_copy = Arc::clone(&protector);
            let do_body = spec.check_body_probe;
            let do_ws = spec.check_ws_upgrade;
            let l7_c = spec.l7_spec.clone();
            let ws_path_c = ws_request_path.clone();
            let ws_hdr_c = ws_target_hdr.clone();
            let local_slots = Arc::clone(&slots);
            set.spawn(async move {
                let _slot = local_slots.acquire().await;
                let res = probe_single_strategy(
                    ip_copy,
                    target_port,
                    host_copy.clone(),
                    compat_copy,
                    strat,
                    do_body,
                    do_ws,
                    l7_c,
                    ws_path_c,
                    ws_hdr_c,
                    tls_timeout,
                    sem_copy,
                    prot_copy,
                )
                .await;
                (res, ip_copy, host_copy)
            });
        }
    }

    let mut results: Vec<StrategyProbeResult> = Vec::new();
    let mut winners = HashMap::new();
    let mut combo_geo_desync: Option<(DesyncStrategy, BlockRootCause, String)> = None;
    let mut service_response: Option<WaveServiceResponse> = None;
    let wave_deadline = tokio::time::Instant::now() + wave_budget;
    let mut grace_deadline: Option<tokio::time::Instant> = None;

    loop {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let now = tokio::time::Instant::now();
        let next_stop = match grace_deadline {
            Some(g) => g.min(wave_deadline),
            None => wave_deadline,
        };
        if now >= next_stop {
            break;
        }
        let rem = next_stop.saturating_duration_since(now);
        match tokio::time::timeout(rem, set.join_next()).await {
            Ok(Some(Ok((attempt, ep_ip, ep_host)))) => {
                let item = attempt.probe;
                if let Some(rc @ BlockRootCause::ServiceRateLimited) = attempt.l7_root_cause {
                    let detail = item.error.clone().unwrap_or_else(|| {
                        format!("HTTP {}", attempt.http_status.unwrap_or_default())
                    });
                    if winners.is_empty() {
                        service_response =
                            Some((rc, attempt.http_status, attempt.retry_after, detail));
                    }
                    results.push(item);
                    break;
                }
                if let Some(
                    rc @ (BlockRootCause::ServiceOutage | BlockRootCause::ServiceAccessDenied),
                ) = attempt.l7_root_cause
                {
                    if winners.is_empty() {
                        let detail = item.error.clone().unwrap_or_else(|| {
                            format!("HTTP {}", attempt.http_status.unwrap_or_default())
                        });
                        service_response =
                            Some((rc, attempt.http_status, attempt.retry_after, detail));
                        results.push(item);
                        break;
                    }
                    results.push(item);
                    continue;
                }
                if matches!(
                    attempt.l7_root_cause,
                    Some(BlockRootCause::ServiceGeoBlocked | BlockRootCause::ServiceWafChallenge)
                ) && combo_geo_desync.is_none()
                {
                    if winners.is_empty() {
                        let detail = item
                            .error
                            .clone()
                            .unwrap_or_else(|| "Geo/WAF block after DPI desync".to_string());
                        if let Some(rc) = attempt.l7_root_cause {
                            combo_geo_desync = Some((attempt.strategy, rc, detail));
                        }
                        results.push(item);
                        break;
                    }
                    results.push(item);
                    continue;
                }
                if item.ok {
                    let existing_ok_rtt = results
                        .iter()
                        .find(|r| r.strategy == item.strategy && r.ok)
                        .and_then(|r| r.tls_rtt_ms);
                    let is_faster = existing_ok_rtt
                        .is_none_or(|prev| item.tls_rtt_ms.unwrap_or(u32::MAX) < prev)
                        || !winners.contains_key(&item.strategy);
                    if is_faster {
                        winners.insert(item.strategy.clone(), (ep_ip, ep_host));
                        results.retain(|r| r.strategy != item.strategy);
                        results.push(item);
                    }
                    if grace_deadline.is_none() {
                        grace_deadline =
                            Some(tokio::time::Instant::now() + Duration::from_millis(400));
                    }
                } else if !results.iter().any(|r| r.strategy == item.strategy) {
                    results.push(item);
                }
                if winners.len() >= max_wins_needed {
                    break;
                }
            }
            Ok(Some(Err(_))) => continue,
            Ok(None) | Err(_) => break,
        }
    }
    set.abort_all();
    WaveExecutionResult {
        results,
        endpoints: winners,
        combo_geo_desync,
        service_response,
    }
}

fn canonical_strategy_info(name: &str) -> Option<(DesyncStrategy, &'static str, u8)> {
    match name {
        "raw_split" => Some((DesyncStrategy::RawSplitSni, "raw_split", 4)),
        "early_two" => Some((DesyncStrategy::EarlyTwo, "early_two", 2)),
        "early_four" => Some((DesyncStrategy::EarlyFour, "early_four", 2)),
        "early_name" => Some((DesyncStrategy::EarlyName, "early_name", 2)),
        "early_two_paced" => Some((DesyncStrategy::EarlyTwoPaced, "early_two_paced", 2)),
        "early_four_paced" => Some((DesyncStrategy::EarlyFourPaced, "early_four_paced", 2)),
        "early_name_paced" => Some((DesyncStrategy::EarlyNamePaced, "early_name_paced", 2)),
        "early_two_hold" => Some((DesyncStrategy::EarlyTwoHold, "early_two_hold", 2)),
        "early_name_hold" => Some((DesyncStrategy::EarlyNameHold, "early_name_hold", 2)),
        "tlsrec_micro_16" => Some((DesyncStrategy::TlsRecMicro16, "tlsrec_micro_16", 1)),
        "tlsrec_micro_sni_oob" => {
            Some((DesyncStrategy::TlsRecMicroSniOob, "tlsrec_micro_sni_oob", 1))
        }
        "disorder_sni_hold" => Some((DesyncStrategy::DisorderSniHold, "disorder_sni_hold", 1)),
        "fake_ttl_early_name" => Some((DesyncStrategy::FakeTtlEarlyName, "fake_ttl_early_name", 2)),
        "early_two_oob" => Some((DesyncStrategy::EarlyTwoOob, "early_two_oob", 2)),
        "tlsrec_micro_8" => Some((DesyncStrategy::TlsRecMicro8, "tlsrec_micro_8", 1)),
        "tlsrec_rand_micro" => Some((DesyncStrategy::TlsRecRandMicro, "tlsrec_rand_micro", 1)),
        "tlsrec_sni_split_hold" => Some((
            DesyncStrategy::TlsRecSniSplitHold,
            "tlsrec_sni_split_hold",
            2,
        )),
        "fake_ttl_micro_sni" => Some((DesyncStrategy::FakeTtlMicroSni, "fake_ttl_micro_sni", 2)),
        "stms_tiny_split" => Some((DesyncStrategy::StmsTinySplit, "stms_tiny_split", 1)),
        "disorder_early_two_oob" => Some((
            DesyncStrategy::DisorderEarlyTwoOob,
            "disorder_early_two_oob",
            1,
        )),
        "http_host_micro_split" => Some((
            DesyncStrategy::HttpHostMicroSplit,
            "http_host_micro_split",
            1,
        )),
        "raw_multisplit" | "raw_multi_split" => {
            Some((DesyncStrategy::RawMultiSplitSni, "raw_multisplit", 3))
        }
        "mss_split" => Some((DesyncStrategy::MssSplitSni, "mss_split", 2)),
        "split1_oob_sni" => Some((DesyncStrategy::Split1OobSni, "split1_oob_sni", 2)),
        "split1_disorder_sni" => {
            Some((DesyncStrategy::Split1DisorderSni, "split1_disorder_sni", 2))
        }
        "disorder1_tlsrec_sni" => Some((
            DesyncStrategy::Disorder1TlsRecSni,
            "disorder1_tlsrec_sni",
            2,
        )),
        "host_fake_split" => Some((DesyncStrategy::HostFakeSplit, "host_fake_split", 2)),
        "fake_ttl3_tlsrec_oob" => {
            Some((DesyncStrategy::FakeTtl3TlsRecOob, "fake_ttl3_tlsrec_oob", 2))
        }
        "multi_disorder_sni" => Some((DesyncStrategy::MultiDisorderSni, "multi_disorder_sni", 1)),
        "winclamp_mss_disorder" => Some((
            DesyncStrategy::WinClampMssDisorder,
            "winclamp_mss_disorder",
            1,
        )),
        "split" => Some((DesyncStrategy::MultiSplitSniTlsRec, "split", 1)),
        "raw_oob" => Some((DesyncStrategy::RawOobSni, "raw_oob", 1)),
        "raw_disorder" => Some((DesyncStrategy::RawDisorderSni, "raw_disorder", 0)),
        "disorder" => Some((DesyncStrategy::DisorderTlsRec, "disorder", 0)),
        "oob" => Some((DesyncStrategy::OobTlsRec, "oob", 0)),
        "disoob" | "dis_oob" => Some((DesyncStrategy::DisOobTlsRec, "disoob", 0)),
        "oob_pos1" => Some((DesyncStrategy::OobPos1, "oob_pos1", 1)),
        "fake_ttl_tlsrec" => Some((DesyncStrategy::FakeTtlTlsRec, "fake_ttl_tlsrec", 2)),
        "fake_ttl_oob" => Some((DesyncStrategy::FakeTtlOob, "fake_ttl_oob", 2)),
        "hybrid_tlsrec_oob" => Some((DesyncStrategy::HybridTlsRecOob, "hybrid_tlsrec_oob", 2)),
        "hybrid_mss_oob" => Some((DesyncStrategy::HybridMssOob, "hybrid_mss_oob", 2)),
        "hybrid_disorder_tlsrec" => Some((
            DesyncStrategy::HybridDisorderMultiTlsRec,
            "hybrid_disorder_tlsrec",
            0,
        )),
        "oob_multisplit" => Some((DesyncStrategy::OobMultiSplit, "oob_multisplit", 1)),
        "ttl2_disorder_mss" => Some((DesyncStrategy::Ttl2DisorderMss, "ttl2_disorder_mss", 1)),
        "ttl3_disorder_oob" => Some((DesyncStrategy::Ttl3DisorderOob, "ttl3_disorder_oob", 0)),
        "tlsrec_ver_fuzz" => Some((DesyncStrategy::TlsRecVerFuzzSni, "tlsrec_ver_fuzz", 0)),
        "sni_micro_ladder" => Some((DesyncStrategy::SniMicroLadder, "sni_micro_ladder", 1)),
        "hybrid_winclamp_oob" => {
            Some((DesyncStrategy::HybridWinClampOob, "hybrid_winclamp_oob", 0))
        }
        _ => None,
    }
}

fn rank_winning_strategy(
    wins: HashMap<&'static str, (u32, u64)>,
    penalized: &BTreeMap<String, Vec<String>>,
    category: &str,
) -> Option<(DesyncStrategy, &'static str)> {
    let (best_name, _) =
        wins.into_iter()
            .max_by(|(name_a, (cnt_a, rtt_a)), (name_b, (cnt_b, rtt_b))| {
                let avg_a = (rtt_a / u64::from((*cnt_a).max(1))) as u32;
                let avg_b = (rtt_b / u64::from((*cnt_b).max(1))) as u32;
                let pen_a = is_strategy_penalized(penalized, category, name_a);
                let pen_b = is_strategy_penalized(penalized, category, name_b);
                let score_a = effective_rank_score_ms(name_a, avg_a, pen_a);
                let score_b = effective_rank_score_ms(name_b, avg_b, pen_b);
                let bias_a = canonical_strategy_info(name_a)
                    .map(|(_, _, b)| b)
                    .unwrap_or(0);
                let bias_b = canonical_strategy_info(name_b)
                    .map(|(_, _, b)| b)
                    .unwrap_or(0);
                pen_b
                    .cmp(&pen_a)
                    .then_with(|| cnt_a.cmp(cnt_b))
                    .then_with(|| score_b.cmp(&score_a))
                    .then_with(|| bias_a.cmp(&bias_b))
                    .then_with(|| strategy_order_rank(name_b).cmp(&strategy_order_rank(name_a)))
                    .then_with(|| name_b.cmp(name_a))
            })?;
    canonical_strategy_info(best_name).map(|(strat, canon, _)| (strat, canon))
}

/// Pure summary builder computing counts, blockers, and winning desync recommendation
/// both globally and per service category (`youtube`, `discord`, `telegram`, etc.),
/// plus per-service `ResolvedDomainStrategy` bindings across stacked domain profiles.
pub fn build_summary(
    base_internet_ok: bool,
    working_doh_servers: Vec<String>,
    quic_blocked: bool,
    targets: &[ServiceTargetReport],
) -> AvailabilityDiagSummary {
    build_summary_with_smart_dns(
        base_internet_ok,
        working_doh_servers,
        quic_blocked,
        targets,
        Vec::new(),
    )
}

fn build_summary_with_smart_dns(
    base_internet_ok: bool,
    working_doh_servers: Vec<String>,
    quic_blocked: bool,
    targets: &[ServiceTargetReport],
    working_smart_dns: Vec<String>,
) -> AvailabilityDiagSummary {
    build_summary_with_smart_dns_and_penalties(
        base_internet_ok,
        working_doh_servers,
        quic_blocked,
        targets,
        working_smart_dns,
        &BTreeMap::new(),
    )
}

fn parse_edge_override_from_bypass(bypass: Option<&str>) -> (Option<String>, Option<u16>) {
    let Some(raw) = bypass else {
        return (None, None);
    };
    let rest = raw
        .strip_prefix("cf_clean_edge:")
        .or_else(|| raw.strip_prefix("edge:"))
        .unwrap_or(raw);
    if let Ok(sa) = rest.parse::<SocketAddr>() {
        if !is_private_or_lan_ip(sa.ip()) {
            return (Some(sa.ip().to_string()), Some(sa.port()));
        }
    }
    if let Ok(ip) = rest.parse::<IpAddr>() {
        if !is_private_or_lan_ip(ip) {
            return (Some(ip.to_string()), None);
        }
    }
    (None, None)
}

fn ensure_report_lock_diagnosis(out: &mut DirectStageOutcome, whitelist_active: bool) {
    let mut state = out.report.lock_diagnosis.clone().unwrap_or_default();
    let is_passing = matches!(
        out.report.status,
        ServiceCheckStatus::OkDirect
            | ServiceCheckStatus::OkWithDesync
            | ServiceCheckStatus::OkViaSmartDns
            | ServiceCheckStatus::OkViaProxy
            | ServiceCheckStatus::OkViaRelay
    );

    if whitelist_active
        && (out.report.status == ServiceCheckStatus::IpTcpBlocked
            || out.used_cf_edge
            || out.edge_ip_override.is_some()
            || out.report.proxy_node_id.is_some()
            || (out.report.category == "telegram"
                && out.report.winning_method == Some(DomainStrategyMethod::TelegramWs)))
    {
        state.whitelist_blocked = true;
    }
    if out.used_cf_edge {
        state.whitelist_blocked = true;
        if state.whitelist_bypass.is_none() {
            if let (Some(ip), port) = (
                out.edge_ip_override,
                out.port_override.unwrap_or(out.report.port),
            ) {
                state.whitelist_bypass =
                    Some(format!("cf_clean_edge:{}", SocketAddr::new(ip, port)));
            } else {
                state.whitelist_bypass = Some("cf_clean_edge".to_string());
            }
        }
    } else if let Some(ip) = out.edge_ip_override {
        if state.whitelist_bypass.is_none() {
            let port = out.port_override.unwrap_or(out.report.port);
            state.whitelist_bypass = Some(format!("edge:{}", SocketAddr::new(ip, port)));
        }
    } else if out.report.status == ServiceCheckStatus::OkWithDesync
        && out
            .report
            .detail
            .as_deref()
            .is_some_and(|d| d.contains("CF Proxy"))
    {
        state.whitelist_blocked = true;
        state
            .whitelist_bypass
            .get_or_insert_with(|| "telegram_cf_proxy".to_string());
    }

    match out.report.root_cause {
        BlockRootCause::DnsPoisoned => {
            state.tspu_blocked = true;
            state
                .tspu_kind
                .get_or_insert_with(|| "dns_poison".to_string());
        }
        BlockRootCause::PathDpiTls => {
            state.tspu_blocked = true;
            state.tspu_kind.get_or_insert_with(|| "tls_sni".to_string());
        }
        BlockRootCause::PathDpi16kThrottle => {
            state.tspu_blocked = true;
            state
                .tspu_kind
                .get_or_insert_with(|| "throttle_16k".to_string());
        }
        BlockRootCause::PathIpBlocked => {
            if whitelist_active {
                state.whitelist_blocked = true;
            } else {
                state.tspu_blocked = true;
                state
                    .tspu_kind
                    .get_or_insert_with(|| "ip_block".to_string());
            }
        }
        BlockRootCause::PathCertMitm => {
            state.tspu_blocked = true;
            state
                .tspu_kind
                .get_or_insert_with(|| "cert_mitm".to_string());
        }
        BlockRootCause::ServiceGeoBlocked => {
            state.target_site_blocked = true;
            state
                .target_site_kind
                .get_or_insert_with(|| "geo_block".to_string());
        }
        BlockRootCause::ServiceWafChallenge => {
            state.target_site_blocked = true;
            state
                .target_site_kind
                .get_or_insert_with(|| "waf_challenge".to_string());
        }
        BlockRootCause::BothPathAndService => {
            state.tspu_blocked = true;
            state.tspu_kind.get_or_insert_with(|| "tls_sni".to_string());
            state.target_site_blocked = true;
            state
                .target_site_kind
                .get_or_insert_with(|| "geo_block".to_string());
        }
        BlockRootCause::None
        | BlockRootCause::ServiceOutage
        | BlockRootCause::ServiceRateLimited
        | BlockRootCause::ServiceAccessDenied
        | BlockRootCause::Inconclusive
        | BlockRootCause::NetworkOffline => {}
    }

    let is_external_win = matches!(
        out.report.status,
        ServiceCheckStatus::OkViaProxy | ServiceCheckStatus::OkViaRelay
    );
    let tspu_strat = if is_external_win {
        out.outer_desync
    } else {
        out.outer_desync.or(out.combo_desync)
    };
    if let Some(strat) = tspu_strat {
        state.tspu_blocked = true;
        state.tspu_kind.get_or_insert_with(|| "tls_sni".to_string());
        state.tspu_bypass = Some(strategy_name(strat).to_string());
    } else if out.report.status == ServiceCheckStatus::OkWithDesync {
        if let Some(ref best) = out.report.best_desync {
            if parse_desync_strategy_name(best).is_some() {
                state.tspu_blocked = true;
                state.tspu_kind.get_or_insert_with(|| "tls_sni".to_string());
                state.tspu_bypass.get_or_insert_with(|| best.clone());
            }
        }
    }

    if matches!(
        out.report.status,
        ServiceCheckStatus::OkViaProxy | ServiceCheckStatus::OkViaRelay
    ) {
        if let Some(ref nid) = out.report.proxy_node_id {
            let prefix = if out.report.status == ServiceCheckStatus::OkViaRelay {
                "wss_relay"
            } else {
                "proxy"
            };
            if state.target_site_blocked && state.target_site_bypass.is_none() {
                state.target_site_bypass = Some(format!("{prefix}:{nid}"));
            }
            if state.whitelist_blocked && state.whitelist_bypass.is_none() {
                state.whitelist_bypass = Some(format!("{prefix}:{nid}"));
            }
            if state.tspu_blocked && state.tspu_bypass.is_none() {
                state.tspu_bypass = Some(format!("{prefix}:{nid}"));
            }
        }
    }

    state.unlocked = is_passing;
    out.report.lock_diagnosis = Some(state);
}

fn format_lock_stack_detail(state: &LockLayerState, base_label: &str, rtt_ms: u32) -> String {
    let mut parts = Vec::with_capacity(3);
    if state.whitelist_blocked {
        let how = state.whitelist_bypass.as_deref().unwrap_or("edge");
        parts.push(format!("L1 whitelist→{how}"));
    }
    if state.tspu_blocked {
        let how = state.tspu_bypass.as_deref().unwrap_or("desync");
        parts.push(format!("L2 tspu→{how}"));
    }
    if state.target_site_blocked {
        let how = state.target_site_bypass.as_deref().unwrap_or(base_label);
        parts.push(format!("L3 site→{how}"));
    }
    if parts.is_empty() {
        format!("{base_label} ({rtt_ms} ms)")
    } else {
        format!("{} ({rtt_ms} ms)", parts.join(" + "))
    }
}

fn build_summary_with_smart_dns_and_penalties(
    base_internet_ok: bool,
    working_doh_servers: Vec<String>,
    quic_blocked: bool,
    targets: &[ServiceTargetReport],
    working_smart_dns: Vec<String>,
    penalized: &BTreeMap<String, Vec<String>>,
) -> AvailabilityDiagSummary {
    build_summary_with_context(
        base_internet_ok,
        false,
        working_doh_servers,
        quic_blocked,
        targets,
        working_smart_dns,
        penalized,
    )
}

fn build_summary_with_context(
    base_internet_ok: bool,
    whitelist_active: bool,
    working_doh_servers: Vec<String>,
    quic_blocked: bool,
    targets: &[ServiceTargetReport],
    working_smart_dns: Vec<String>,
    penalized: &BTreeMap<String, Vec<String>>,
) -> AvailabilityDiagSummary {
    let mut direct_ok_count = 0u32;
    let mut bypass_ok_count = 0u32;
    let mut blocked_count = 0u32;
    let mut layered_unlock_count = 0u32;
    let mut telegram_ip_blocked = false;
    let mut strat_wins: HashMap<&'static str, (u32, u64)> = HashMap::new();
    let mut cat_wins: HashMap<String, HashMap<&'static str, (u32, u64)>> = HashMap::new();
    let mut fallback_strat_wins: HashMap<&'static str, (u32, u64)> = HashMap::new();
    let mut fallback_cat_wins: HashMap<String, HashMap<&'static str, (u32, u64)>> = HashMap::new();
    let mut recommended_telegram_dc_ips = BTreeMap::new();
    let mut resolved_service_strategies: BTreeMap<String, ResolvedDomainStrategy> = BTreeMap::new();

    let mut telegram_ws_passing = false;

    for t in targets {
        if t.lock_diagnosis
            .as_ref()
            .is_some_and(|l| l.unlocked && l.is_multi_layer())
        {
            layered_unlock_count += 1;
        }
        match t.status {
            ServiceCheckStatus::OkDirect => direct_ok_count += 1,
            ServiceCheckStatus::OkWithDesync
            | ServiceCheckStatus::OkViaSmartDns
            | ServiceCheckStatus::OkViaProxy
            | ServiceCheckStatus::OkViaRelay => bypass_ok_count += 1,
            ServiceCheckStatus::DpiTlsBlock
            | ServiceCheckStatus::DpiThrottle16k
            | ServiceCheckStatus::IpTcpBlocked
            | ServiceCheckStatus::DnsBlocked
            | ServiceCheckStatus::CertMitm
            | ServiceCheckStatus::GeoBlocked
            | ServiceCheckStatus::WafBlocked
            | ServiceCheckStatus::BothPathAndGeoBlocked
            | ServiceCheckStatus::NetworkOffline => blocked_count += 1,
            ServiceCheckStatus::ServiceUnavailable => {}
        }
        let is_tg_ws_or_mtproto = t.id.starts_with("telegram_ws")
            || t.winning_method == Some(DomainStrategyMethod::TelegramWs)
            || {
                let h = t.host.trim().to_ascii_lowercase();
                (h.ends_with(".web.telegram.org")
                    && (h.starts_with("kws") || h.starts_with("zws") || h.starts_with("vesta")))
                    || h.parse::<IpAddr>().is_ok_and(is_telegram_dc_ip)
            };
        if is_tg_ws_or_mtproto
            && matches!(
                t.status,
                ServiceCheckStatus::OkDirect
                    | ServiceCheckStatus::OkWithDesync
                    | ServiceCheckStatus::OkViaProxy
                    | ServiceCheckStatus::OkViaRelay
            )
        {
            telegram_ws_passing = true;
            if let Some(ref ip_str) = t.resolved_ip {
                if ip_str.parse::<IpAddr>().is_ok_and(is_telegram_dc_ip) {
                    let h = t.host.trim().to_ascii_lowercase();
                    let dc =
                        if t.id == "telegram_ws4" || h.starts_with("kws4") || h.starts_with("zws4")
                        {
                            4u8
                        } else {
                            2u8
                        };
                    recommended_telegram_dc_ips.insert(dc, ip_str.clone());
                }
            }
        }
        if t.category == "telegram"
            && t.tls_ok.is_none()
            && t.status == ServiceCheckStatus::IpTcpBlocked
        {
            telegram_ip_blocked = true;
        }
        // Count coverage across targets. Retries on other endpoints of one target
        // contribute only its best successful latency, regardless of completion order.
        let mut target_wins = BTreeMap::new();
        for s in t.strategies.iter().filter(|s| s.ok) {
            if let Some((_, canon, _)) = canonical_strategy_info(&s.strategy) {
                let rtt = u64::from(s.tls_rtt_ms.unwrap_or(5000));
                let best = target_wins.entry(canon).or_insert(rtt);
                *best = (*best).min(rtt);
            }
        }
        let role_for_target =
            crate::service_role::service_role(&t.category, &t.host, t.host.parse().ok());
        for (canon, rtt) in target_wins {
            {
                let fb = fallback_strat_wins.entry(canon).or_insert((0, 0));
                fb.0 += 1;
                fb.1 += rtt;
            }
            if !t.category.is_empty() && t.category != "reference" {
                let fb_cat = fallback_cat_wins
                    .entry(t.category.clone())
                    .or_default()
                    .entry(canon)
                    .or_insert((0, 0));
                fb_cat.0 += 1;
                fb_cat.1 += rtt;
            }
            if is_strategy_penalized(penalized, role_for_target, canon) {
                continue;
            }
            {
                let entry = strat_wins.entry(canon).or_insert((0, 0));
                entry.0 += 1;
                entry.1 += rtt;
            }
            if !t.category.is_empty() && t.category != "reference" {
                let cat_entry = cat_wins
                    .entry(t.category.clone())
                    .or_default()
                    .entry(canon)
                    .or_insert((0, 0));
                cat_entry.0 += 1;
                cat_entry.1 += rtt;
            }
        }

        if let (Some(ref pid), Some(ref sid)) = (&t.profile_id, &t.service_id) {
            let key = format!("{pid}:{sid}");
            let is_ok = matches!(
                t.status,
                ServiceCheckStatus::OkDirect
                    | ServiceCheckStatus::OkWithDesync
                    | ServiceCheckStatus::OkViaSmartDns
                    | ServiceCheckStatus::OkViaProxy
                    | ServiceCheckStatus::OkViaRelay
            );
            let method = t.winning_method.unwrap_or(match t.status {
                ServiceCheckStatus::OkDirect => DomainStrategyMethod::Direct,
                ServiceCheckStatus::OkWithDesync => {
                    if t.best_desync.as_deref().is_some_and(|s| {
                        s.contains("ws") || s.contains("cf_") || s.contains("mtproto")
                    }) {
                        DomainStrategyMethod::TelegramWs
                    } else {
                        DomainStrategyMethod::DpiDesync
                    }
                }
                ServiceCheckStatus::OkViaSmartDns => {
                    if t.best_desync.is_some() {
                        DomainStrategyMethod::SmartDnsWithDesync
                    } else {
                        DomainStrategyMethod::SmartDns
                    }
                }
                ServiceCheckStatus::OkViaProxy => DomainStrategyMethod::UserProxy,
                ServiceCheckStatus::OkViaRelay => DomainStrategyMethod::WssRelay,
                _ => DomainStrategyMethod::Direct,
            });
            let desync_mode = t
                .best_desync
                .as_deref()
                .and_then(parse_desync_strategy_name)
                .map(strategy_to_desync_mode);
            let tcp_mss = t
                .best_desync
                .as_deref()
                .and_then(parse_desync_strategy_name)
                .and_then(|s| strategy_tcp_mss(s, &LocalCompatProfile::default()));
            let is_tg_static_web = sid == "telegram"
                && t.host
                    .trim()
                    .trim_end_matches('.')
                    .eq_ignore_ascii_case("web.telegram.org");
            let should_insert = if t.status == ServiceCheckStatus::ServiceUnavailable
                || is_tg_static_web
            {
                false
            } else {
                match resolved_service_strategies.get(&key) {
                    None => true,
                    Some(prev) => {
                        let is_bypass_method = method != DomainStrategyMethod::Direct;
                        let prev_is_bypass = prev.method != DomainStrategyMethod::Direct;
                        if sid == "telegram" {
                            let prev_ok = prev_is_bypass || prev.root_cause == BlockRootCause::None;
                            let upgrade_direct_to_desync = !prev_is_bypass
                                && is_ok
                                && matches!(
                                    method,
                                    DomainStrategyMethod::DpiDesync
                                        | DomainStrategyMethod::SmartDnsWithDesync
                                        | DomainStrategyMethod::TelegramWs
                                );
                            (is_ok && !prev_ok) || upgrade_direct_to_desync
                        } else {
                            let prev_healthy_direct =
                                !prev_is_bypass && prev.root_cause == BlockRootCause::None;
                            let overwrite_direct_with_block = prev_healthy_direct && !is_ok;
                            let upgrade_with_bypass = is_ok && is_bypass_method && !prev_is_bypass;
                            let replace_offline =
                                is_ok && prev.root_cause == BlockRootCause::NetworkOffline;
                            overwrite_direct_with_block || upgrade_with_bypass || replace_offline
                        }
                    }
                }
            };
            let active_layers = t
                .lock_diagnosis
                .as_ref()
                .map(|l| l.active_layers())
                .unwrap_or_default();
            let outer_desync_mode = t
                .lock_diagnosis
                .as_ref()
                .and_then(|l| l.tspu_bypass.as_deref())
                .and_then(parse_desync_strategy_name)
                .map(strategy_to_desync_mode)
                .filter(|_| {
                    matches!(
                        method,
                        DomainStrategyMethod::UserProxy | DomainStrategyMethod::WssRelay
                    )
                });
            let (edge_ip_override, edge_port_override) = t
                .lock_diagnosis
                .as_ref()
                .map(|l| parse_edge_override_from_bypass(l.whitelist_bypass.as_deref()))
                .unwrap_or((None, None));
            let binding = ResolvedDomainStrategy {
                method,
                root_cause: t.root_cause,
                desync_mode,
                tcp_mss,
                smart_dns_id: t.smart_dns_id.clone(),
                backup_smart_dns_id: t.backup_smart_dns_id.clone(),
                proxy_node_id: t.proxy_node_id.clone(),
                rtt_ms: t.tls_rtt_ms.or(t.tcp_rtt_ms),
                detail: t.detail.clone(),
                active_layers,
                outer_desync_mode,
                edge_ip_override,
                edge_port_override,
            };
            if is_ok
                && (t.port == 443 || t.tls_ok == Some(true) || binding.edge_port_override.is_some())
                && t.host.parse::<IpAddr>().is_err()
            {
                resolved_service_strategies.insert(
                    format!("{key}@{}", t.host.to_ascii_lowercase()),
                    binding.clone(),
                );
            }
            if should_insert {
                resolved_service_strategies.insert(key, binding);
            }
        }
    }

    if strat_wins.is_empty() && !fallback_strat_wins.is_empty() {
        strat_wins = fallback_strat_wins;
    }
    let (recommended_desync_mode, recommended_strategy_label) =
        match rank_winning_strategy(strat_wins, penalized, "*") {
            Some((strat, name)) => (Some(strategy_to_desync_mode(strat)), Some(name.to_string())),
            None => (None, None),
        };

    let mut recommended_category_modes = BTreeMap::new();
    for (cat, fb_wins) in fallback_cat_wins {
        let wins = cat_wins.remove(&cat).unwrap_or(fb_wins);
        if let Some((strat, _)) = rank_winning_strategy(wins, penalized, &cat) {
            recommended_category_modes.insert(cat, strategy_to_desync_mode(strat));
        }
    }
    for t in targets {
        if t.category.is_empty()
            || t.category == "reference"
            || t.host.trim().is_empty()
            || t.status != ServiceCheckStatus::OkWithDesync
        {
            continue;
        }
        let Some(target_mode) = t
            .best_desync
            .as_deref()
            .and_then(parse_desync_strategy_name)
            .map(strategy_to_desync_mode)
        else {
            continue;
        };
        let cat_mode = recommended_category_modes.get(&t.category).copied();
        if cat_mode != Some(target_mode) {
            let cat_mode_passed_target = cat_mode.is_some_and(|cm| {
                t.strategies.iter().any(|s| {
                    s.ok && parse_desync_strategy_name(s.strategy.as_str())
                        .map(strategy_to_desync_mode)
                        == Some(cm)
                })
            });
            if !cat_mode_passed_target {
                recommended_category_modes.insert(t.host.trim().to_ascii_lowercase(), target_mode);
            }
        }
    }

    if telegram_ws_passing {
        telegram_ip_blocked = false;
    }

    let effective_base_internet_ok = base_internet_ok || direct_ok_count > 0 || bypass_ok_count > 0;

    let verdict_code = if !effective_base_internet_ok {
        "network_offline"
    } else if recommended_desync_mode.is_some() || bypass_ok_count > 0 {
        "desync_recommended"
    } else if whitelist_active && bypass_ok_count == 0 {
        "whitelist_restricted"
    } else if telegram_ip_blocked && blocked_count == 0 {
        "telegram_ip_blocked"
    } else if blocked_count > 0 {
        "dpi_or_ip_blocked"
    } else {
        "all_direct_ok"
    }
    .to_string();

    AvailabilityDiagSummary {
        base_internet_ok: effective_base_internet_ok,
        whitelist_active,
        working_doh_servers,
        quic_blocked,
        telegram_ip_blocked,
        recommended_desync_mode,
        recommended_strategy_label,
        recommended_category_modes,
        recommended_telegram_dc_ips,
        direct_ok_count,
        bypass_ok_count,
        blocked_count,
        layered_unlock_count,
        verdict_code,
        resolved_service_strategies,
        working_smart_dns,
    }
}

/// Runs fast, staged parallel availability and root-cause strategy selection (Wave 0 + Wave 1 + Wave 2 + Proxy/Relay/Smart DNS)
/// without external node secrets.
pub async fn run_availability_diagnostics_with_progress(
    req: &AvailabilityDiagRequest,
    protector: SharedProtector,
    progress: Option<DiagProgressSink>,
    cancel: Arc<AtomicBool>,
) -> AvailabilityDiagReport {
    run_availability_diagnostics_with_secrets(
        req,
        &SecretBundle::default(),
        protector,
        progress,
        cancel,
    )
    .await
}

fn target_mode(req: &AvailabilityDiagRequest, spec: &DynTargetSpec) -> Option<TcpDesyncMode> {
    let modes = &req.compat_profile.sni_strategy_map;
    resolve_sni_override_mode(Some(&spec.host), modes)
        .or_else(|| modes.get(&spec.category).copied())
}

fn penalty_scope(spec: &DynTargetSpec) -> &str {
    crate::service_role::service_role(&spec.category, &spec.host, spec.host.parse().ok())
}

fn cached_strategy(req: &AvailabilityDiagRequest, spec: &DynTargetSpec) -> Option<DesyncStrategy> {
    target_mode(req, spec)
        .or(req.cached_desync_hint)
        .filter(|mode| *mode != TcpDesyncMode::Auto)
        .map(|mode| resolve_strategy(mode, None))
        .filter(|strategy| {
            req.compat_profile.tls_record_split
                || !crate::local_compat::strategy_uses_tls_record_split(*strategy)
        })
        .filter(|strategy| {
            !is_strategy_penalized(
                &req.penalized_strategies,
                penalty_scope(spec),
                strategy_name(*strategy),
            )
        })
}

/// Full root-cause availability and strategy diagnostics with access to `SecretBundle` for WSS Relay / Proxy probing.
pub async fn run_availability_diagnostics_with_secrets(
    req: &AvailabilityDiagRequest,
    secrets: &SecretBundle,
    protector: SharedProtector,
    progress: Option<DiagProgressSink>,
    cancel: Arc<AtomicBool>,
) -> AvailabilityDiagReport {
    let started = Instant::now();
    let hard_cap = Duration::from_secs(if req.focused {
        8
    } else if req.mode == AvailabilityDiagMode::Quick {
        16
    } else {
        26
    });
    let hard_deadline = tokio::time::Instant::now() + hard_cap;
    // Individual stages share the search budget. Allow one second to collect
    // completed measurements, including when the last wave used its full budget.
    let stages = run_diagnostic_stages(req, secrets, protector, progress, &cancel, hard_deadline);
    match tokio::time::timeout_at(hard_deadline + Duration::from_secs(1), stages).await {
        Ok(report) => report,
        Err(_) => failed_diagnostics(req.mode, started, &cancel, "diagnostics_timeout"),
    }
}

fn failed_diagnostics(
    mode: AvailabilityDiagMode,
    started: Instant,
    cancel: &AtomicBool,
    reason: &str,
) -> AvailabilityDiagReport {
    let error = if cancel.load(Ordering::Relaxed) {
        "cancelled"
    } else {
        reason
    };
    AvailabilityDiagReport {
        ok: false,
        mode,
        elapsed_ms: started.elapsed().as_millis() as u32,
        summary: AvailabilityDiagSummary {
            verdict_code: error.to_owned(),
            ..AvailabilityDiagSummary::default()
        },
        targets: Vec::new(),
        error: Some(error.to_owned()),
    }
}

fn stop_route_search(status: ServiceCheckStatus) -> bool {
    matches!(
        status,
        ServiceCheckStatus::ServiceUnavailable
            | ServiceCheckStatus::CertMitm
            | ServiceCheckStatus::WafBlocked
    )
}

async fn run_diagnostic_stages(
    req: &AvailabilityDiagRequest,
    secrets: &SecretBundle,
    protector: SharedProtector,
    progress: Option<DiagProgressSink>,
    cancel: &Arc<AtomicBool>,
    hard_deadline: tokio::time::Instant,
) -> AvailabilityDiagReport {
    let started = Instant::now();
    let cancel = Arc::clone(cancel);
    let sem = Arc::new(Semaphore::new(MAX_PARALLEL_PROBES));
    let phase1_timeout = Duration::from_millis(1600);

    emit_stage_progress(
        &progress,
        "doh",
        6,
        started,
        None,
        Some("Checking protected DoH and base link"),
    );

    // Stage 1: probe primary DoH resolvers concurrently, falling back to secondary ASNs + TLS-desynced DoH.
    let mut working_doh =
        probe_doh_batch(PRIMARY_DOH_ENDPOINTS, phase1_timeout, false, &protector).await;
    if working_doh.len() < 2 && !cancel.load(Ordering::Relaxed) {
        let secondary =
            probe_doh_batch(SECONDARY_DOH_ENDPOINTS, phase1_timeout, false, &protector).await;
        if !cancel.load(Ordering::Relaxed) {
            let primary_desync =
                probe_doh_batch(PRIMARY_DOH_ENDPOINTS, phase1_timeout, true, &protector).await;
            for candidate in secondary.into_iter().chain(primary_desync) {
                if !working_doh
                    .iter()
                    .any(|existing| existing.addr == candidate.addr)
                {
                    working_doh.push(candidate);
                }
            }
        }
    }
    working_doh.sort_by_key(|d| (d.use_desync, d.rtt_ms));
    let working_doh_labels: Vec<String> = working_doh
        .iter()
        .map(|d| {
            if d.use_desync {
                format!("{}+desync ({} ms)", d.label, d.rtt_ms)
            } else {
                format!("{} ({} ms)", d.label, d.rtt_ms)
            }
        })
        .collect();

    if cancel.load(Ordering::Relaxed) {
        emit_stage_progress(&progress, "cancelled", 100, started, None, None);
        return AvailabilityDiagReport {
            ok: false,
            mode: req.mode,
            elapsed_ms: started.elapsed().as_millis() as u32,
            summary: AvailabilityDiagSummary {
                base_internet_ok: !working_doh.is_empty(),
                working_doh_servers: working_doh_labels,
                verdict_code: "cancelled".to_string(),
                ..AvailabilityDiagSummary::default()
            },
            targets: Vec::new(),
            error: Some("cancelled".to_string()),
        };
    }

    let (yaru_ok, cf_204_ok, gstatic_ok) = tokio::join!(
        probe_base_host_with_path(
            "ya.ru",
            "/",
            &[200, 204, 301, 302, 303, 307, 308],
            &working_doh,
            phase1_timeout,
            &protector,
        ),
        probe_base_host_with_path(
            "cp.cloudflare.com",
            "/generate_204",
            &[200, 204],
            &working_doh,
            phase1_timeout,
            &protector,
        ),
        async {
            if req.mode == AvailabilityDiagMode::Full {
                probe_base_host_with_path(
                    "connectivitycheck.gstatic.com",
                    "/generate_204",
                    &[200, 204],
                    &working_doh,
                    phase1_timeout,
                    &protector,
                )
                .await
            } else {
                false
            }
        },
    );
    let foreign_ok = !working_doh.is_empty() || cf_204_ok || gstatic_ok;
    let domestic_tcp_ok = if !foreign_ok && !yaru_ok {
        connect_tcp_protected(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(77, 88, 55, 242)), 443),
            Duration::from_millis(1600),
            protector.as_ref(),
            true,
        )
        .await
        .is_ok()
    } else {
        false
    };
    let whitelist_active = !foreign_ok && (yaru_ok || domestic_tcp_ok);
    let base_internet_ok = foreign_ok || yaru_ok || domestic_tcp_ok;
    if whitelist_active {
        emit_stage_progress(
            &progress,
            "doh",
            12,
            started,
            None,
            Some("Whitelist mode detected — foreign IPs restricted"),
        );
    }

    if req.focused && req.domain_profiles.is_empty() {
        return failed_diagnostics(req.mode, started, &cancel, "no_selected_targets");
    }
    let specs: Vec<DynTargetSpec> = if !req.domain_profiles.is_empty() {
        let built =
            build_targets_from_domain_profiles_scoped(&req.domain_profiles, req.mode, req.focused);
        if built.is_empty() && req.focused {
            return failed_diagnostics(req.mode, started, &cancel, "no_selected_targets");
        }
        if built.is_empty() {
            QUICK_TARGETS
                .iter()
                .copied()
                .map(DynTargetSpec::from)
                .collect()
        } else {
            built
        }
    } else {
        let mut s: Vec<DynTargetSpec> = QUICK_TARGETS
            .iter()
            .copied()
            .map(DynTargetSpec::from)
            .collect();
        if req.mode == AvailabilityDiagMode::Full {
            s.extend(FULL_EXTRA_TARGETS.iter().copied().map(DynTargetSpec::from));
        }
        s
    };
    let total_targets = specs.len().max(1);

    if cancel.load(Ordering::Relaxed) {
        emit_stage_progress(
            &progress,
            "cancelled",
            100,
            started,
            None,
            Some("cancelled"),
        );
        return AvailabilityDiagReport {
            ok: false,
            mode: req.mode,
            elapsed_ms: started.elapsed().as_millis() as u32,
            summary: AvailabilityDiagSummary {
                base_internet_ok,
                whitelist_active,
                working_doh_servers: working_doh_labels,
                verdict_code: "cancelled".to_string(),
                ..AvailabilityDiagSummary::default()
            },
            targets: Vec::new(),
            error: Some("cancelled".to_string()),
        };
    }

    emit_stage_progress(&progress, "direct", 16, started, None, None);

    // Stage 2: Layered Direct + L7 root-cause diagnosis across all targets concurrently
    let mut direct_set = JoinSet::new();
    for (idx, spec) in specs.iter().cloned().enumerate() {
        let doh_c = working_doh.clone();
        let compat_c = req.compat_profile.clone();
        let penalized_c = req.penalized_strategies.clone();
        let sem_c = Arc::clone(&sem);
        let prot_c = Arc::clone(&protector);
        let mode = req.mode;
        direct_set.spawn(async move {
            let outcome = probe_target_direct_stage(
                spec.clone(),
                mode,
                base_internet_ok,
                doh_c,
                compat_c,
                penalized_c,
                sem_c,
                prot_c,
            )
            .await;
            (idx, spec, outcome)
        });
    }

    let mut outcomes: Vec<Option<(DynTargetSpec, DirectStageOutcome)>> =
        std::iter::repeat_with(|| None).take(specs.len()).collect();
    let mut direct_done = 0usize;
    while let Some(res) = direct_set.join_next().await {
        if let Ok((idx, spec, outcome)) = res {
            direct_done += 1;
            let pct = 16 + ((direct_done * 18) / total_targets) as u8;
            let st_label = if outcome.report.status == ServiceCheckStatus::OkDirect {
                "ok_direct"
            } else if outcome.report.status == ServiceCheckStatus::ServiceUnavailable {
                "service_unavailable"
            } else if outcome.needs_desync {
                "probing"
            } else {
                "blocked"
            };
            emit_target_progress(
                &progress,
                "direct",
                pct,
                started,
                &spec,
                st_label,
                &outcome.report,
            );
            outcomes[idx] = Some((spec, outcome));
        } else {
            return failed_diagnostics(req.mode, started, &cancel, "incomplete_diagnostics");
        }
        if cancel.load(Ordering::Relaxed) {
            direct_set.abort_all();
            break;
        }
    }

    let tls_timeout = Duration::from_millis(if req.mode == AvailabilityDiagMode::Quick {
        1700
    } else if req.mode == AvailabilityDiagMode::VerifyOnly {
        1500
    } else {
        2000
    });

    if req.mode == AvailabilityDiagMode::VerifyOnly {
        if base_internet_ok && !cancel.load(Ordering::Relaxed) {
            emit_stage_progress(
                &progress,
                "verify_only",
                52,
                started,
                None,
                Some("Verifying active strategies"),
            );
            let doh_tuples: Vec<(SocketAddr, &str, &str)> = working_doh
                .iter()
                .map(|d| (d.addr, d.host, d.path))
                .collect();
            let mut ext_nodes = req.external_nodes.clone();
            ext_nodes.sort_by_key(|n| n.priority);

            for slot in &mut outcomes {
                let verify_rem =
                    hard_deadline.saturating_duration_since(tokio::time::Instant::now());
                if cancel.load(Ordering::Relaxed) || verify_rem < Duration::from_millis(250) {
                    break;
                }
                let Some((spec, out)) = slot.as_mut() else {
                    continue;
                };
                if out.report.status == ServiceCheckStatus::OkDirect
                    || stop_route_search(out.report.status)
                {
                    continue;
                }

                let matching_rule = req.domain_profiles.iter().find_map(|prof| {
                    if !prof.enabled {
                        return None;
                    }
                    if let (Some(ref pid), Some(ref sid)) = (&spec.profile_id, &spec.service_id) {
                        if &prof.id == pid {
                            return prof.rules.iter().find(|r| &r.id == sid);
                        }
                    }
                    None
                });

                let mut preferred_ext_id: Option<String> = None;
                let mut explicit_desync: Option<TcpDesyncMode> = None;
                let mut learned_desync: Option<TcpDesyncMode> = None;
                let mut learned_outer_desync: Option<DesyncStrategy> = None;
                let mut learned_edge_override: Option<SocketAddr> = None;
                let mut prefer_telegram_ws = false;
                if let Some(rule) = matching_rule {
                    match &rule.action {
                        DomainRouteAction::Node { node_id } => {
                            preferred_ext_id = Some(node_id.clone());
                        }
                        DomainRouteAction::DpiDesync { mode } => {
                            explicit_desync = Some(*mode);
                        }
                        DomainRouteAction::Auto => {
                            let norm_host =
                                spec.host.trim().trim_end_matches('.').to_ascii_lowercase();
                            if let Some(rb) = rule
                                .resolved_by_host
                                .get(&norm_host)
                                .or_else(|| rule.resolved_by_host.get(&spec.host))
                                .or(rule.resolved_binding.as_ref())
                            {
                                learned_outer_desync =
                                    rb.outer_desync_mode.map(|m| resolve_strategy(m, None));
                                learned_edge_override = rb
                                    .edge_ip_override
                                    .as_deref()
                                    .and_then(|s| s.parse::<IpAddr>().ok())
                                    .filter(|ip| !is_private_or_lan_ip(*ip))
                                    .map(|ip| {
                                        SocketAddr::new(
                                            ip,
                                            rb.edge_port_override.unwrap_or(spec.port),
                                        )
                                    });
                                match rb.method {
                                    DomainStrategyMethod::UserProxy
                                    | DomainStrategyMethod::WssRelay => {
                                        preferred_ext_id = rb.proxy_node_id.clone();
                                    }
                                    DomainStrategyMethod::DpiDesync => {
                                        learned_desync = rb.desync_mode;
                                    }
                                    DomainStrategyMethod::TelegramWs => {
                                        prefer_telegram_ws = true;
                                        learned_desync = rb.desync_mode;
                                    }
                                    DomainStrategyMethod::Direct
                                    | DomainStrategyMethod::SmartDns
                                    | DomainStrategyMethod::SmartDnsWithDesync => {}
                                }
                            }
                        }
                        _ => {}
                    }
                }

                let allows_proxy = spec
                    .strategy_chain
                    .contains(&DomainStrategyMethod::UserProxy);
                let allows_relay = spec
                    .strategy_chain
                    .contains(&DomainStrategyMethod::WssRelay);
                let should_check_ext = preferred_ext_id.is_some()
                    || (out.needs_geo_ip_bypass && (allows_proxy || allows_relay));

                let mut solved = false;
                if should_check_ext && spec.is_tls && !ext_nodes.is_empty() {
                    let l7 = spec.l7_spec.clone().unwrap_or_else(|| L7ProbeSpec {
                        http_path: "/".to_string(),
                        ok_http_statuses: Vec::new(),
                        geo_block_markers: Vec::new(),
                        check_geo_block: false,
                        check_body_20kb: spec.check_body_probe,
                    });
                    let mut ordered_nodes: Vec<&bootfi_model::NodeConfig> = Vec::new();
                    if let Some(ref pid) = preferred_ext_id {
                        if let Some(n) = ext_nodes.iter().find(|n| n.enabled && &n.id == pid) {
                            ordered_nodes.push(n);
                        }
                    }
                    for n in &ext_nodes {
                        if n.enabled && ordered_nodes.iter().all(|o| o.id != n.id) {
                            let is_relay = matches!(
                                n.kind,
                                NodeKind::WssRelay(_)
                                    | NodeKind::XhttpRelay(_)
                                    | NodeKind::XdriveRelay(_)
                                    | NodeKind::WasmTransport(_)
                                    | NodeKind::ProxyPool(_)
                                    | NodeKind::DnsTunnel(_)
                                    | NodeKind::Vless(_)
                                    | NodeKind::Hysteria2(_)
                                    | NodeKind::Warp(_)
                                    | NodeKind::TrustTunnel(_)
                                    | NodeKind::AnyTls(_)
                                    | NodeKind::TurnRelay(_)
                                    | NodeKind::WebRtcSfu(_)
                            );
                            let is_proxy = matches!(
                                n.kind,
                                NodeKind::Socks5(_)
                                    | NodeKind::HttpProxy(_)
                                    | NodeKind::HttpsProxy(_)
                            );
                            if (is_relay && allows_relay) || (is_proxy && allows_proxy) {
                                ordered_nodes.push(n);
                            }
                        }
                    }
                    let mut saw_proxy_auth: Option<String> = None;
                    for node in ordered_nodes {
                        let ext_rem =
                            hard_deadline.saturating_duration_since(tokio::time::Instant::now());
                        if cancel.load(Ordering::Relaxed) || ext_rem < Duration::from_millis(250) {
                            break;
                        }
                        let ext_budget = ext_rem.min(Duration::from_millis(2400));
                        let node_edge_override = learned_edge_override.map(|sa| {
                            if sa.port() == spec.port {
                                let node_port = match &node.kind {
                                    NodeKind::Socks5(p) => p.port,
                                    NodeKind::HttpProxy(p) => p.port,
                                    NodeKind::HttpsProxy(p) => p.port,
                                    _ => sa.port(),
                                };
                                SocketAddr::new(sa.ip(), node_port)
                            } else {
                                sa
                            }
                        });
                        match tokio::time::timeout(
                            ext_budget,
                            probe_target_via_external_node_layered(
                                node,
                                secrets,
                                &doh_tuples,
                                &req.compat_profile,
                                &spec.host,
                                spec.port,
                                &l7,
                                learned_outer_desync,
                                node_edge_override,
                                false,
                                true,
                                ext_budget,
                                Arc::clone(&protector),
                            ),
                        )
                        .await
                        .unwrap_or_else(|_| {
                            Err(ExternalProbeError::OuterUnreachable(
                                "probe_timeout".to_string(),
                            ))
                        }) {
                            Ok(ext_ok) => {
                                let used_relay = ext_ok.used_relay;
                                let rtt_ms = ext_ok.rtt_ms;
                                let mut state =
                                    out.report.lock_diagnosis.clone().unwrap_or_default();
                                if whitelist_active
                                    || ext_ok.used_cf_edge
                                    || ext_ok.used_edge_ip.is_some()
                                {
                                    state.whitelist_blocked = true;
                                    if let (Some(eip), Some(eport)) =
                                        (ext_ok.used_edge_ip, ext_ok.used_edge_port)
                                    {
                                        out.edge_ip_override = Some(eip);
                                        out.port_override = Some(eport);
                                        out.used_cf_edge = ext_ok.used_cf_edge;
                                        state.whitelist_bypass = Some(format!(
                                            "{}:{}",
                                            if ext_ok.used_cf_edge {
                                                "cf_clean_edge"
                                            } else {
                                                "edge"
                                            },
                                            SocketAddr::new(eip, eport)
                                        ));
                                    }
                                }
                                if let Some(outer_strat) = ext_ok.used_outer_desync {
                                    state.tspu_blocked = true;
                                    state.tspu_kind.get_or_insert_with(|| "tls_sni".to_string());
                                    state.tspu_bypass =
                                        Some(strategy_name(outer_strat).to_string());
                                    out.outer_desync = Some(outer_strat);
                                }
                                let prefix = if used_relay { "wss_relay" } else { "proxy" };
                                if matches!(
                                    out.report.status,
                                    ServiceCheckStatus::GeoBlocked
                                        | ServiceCheckStatus::WafBlocked
                                        | ServiceCheckStatus::BothPathAndGeoBlocked
                                ) || state.target_site_blocked
                                {
                                    state.target_site_blocked = true;
                                    state
                                        .target_site_kind
                                        .get_or_insert_with(|| "geo_block".to_string());
                                    state.target_site_bypass =
                                        Some(format!("{prefix}:{}", node.id));
                                }
                                state.unlocked = true;
                                out.report.lock_diagnosis = Some(state.clone());
                                out.report.status = if used_relay {
                                    ServiceCheckStatus::OkViaRelay
                                } else {
                                    ServiceCheckStatus::OkViaProxy
                                };
                                out.report.winning_method = Some(if used_relay {
                                    DomainStrategyMethod::WssRelay
                                } else {
                                    DomainStrategyMethod::UserProxy
                                });
                                out.report.proxy_node_id = Some(node.id.clone());
                                out.report.tls_rtt_ms = Some(rtt_ms);
                                out.report.best_desync = Some(node.name.clone());
                                out.report.detail =
                                    Some(format_lock_stack_detail(&state, &node.name, rtt_ms));
                                solved = true;
                                break;
                            }
                            Err(ExternalProbeError::OuterAuth(msg)) => {
                                saw_proxy_auth.get_or_insert(msg);
                            }
                            Err(ExternalProbeError::InnerServiceResponse {
                                http_status,
                                retry_after,
                                root_cause,
                                detail,
                            }) => {
                                apply_service_response_to_outcome(
                                    out,
                                    root_cause,
                                    http_status,
                                    retry_after,
                                    detail,
                                );
                                solved = true;
                                break;
                            }
                            Err(_) => {}
                        }
                    }
                    if !solved {
                        if let Some(auth_msg) = saw_proxy_auth {
                            out.report.status = ServiceCheckStatus::ServiceUnavailable;
                            out.report.root_cause = BlockRootCause::ServiceAccessDenied;
                            out.report.http_status = Some(407);
                            out.report.detail = Some(auth_msg);
                            solved = true;
                        }
                    }
                }

                if !solved
                    && out.report.status == ServiceCheckStatus::IpTcpBlocked
                    && explicit_desync.is_none()
                    && target_mode(req, spec).is_none()
                    && learned_desync.is_none()
                    && spec.is_tls
                {
                    if let Some(edge_sa) = learned_edge_override {
                        let edge_rem =
                            hard_deadline.saturating_duration_since(tokio::time::Instant::now());
                        if edge_rem >= Duration::from_millis(250) {
                            let edge_budget = edge_rem.min(Duration::from_millis(1600));
                            if let Ok(tcp_stream) = connect_tcp_protected(
                                edge_sa,
                                edge_budget,
                                protector.as_ref(),
                                true,
                            )
                            .await
                            {
                                let direct_res = probe_direct_tls_and_l7(
                                    tcp_stream,
                                    spec,
                                    tls_timeout.min(edge_rem),
                                )
                                .await;
                                if direct_res.cert_mitm {
                                    out.needs_desync = false;
                                    out.needs_geo_ip_bypass = false;
                                    out.report.status = ServiceCheckStatus::CertMitm;
                                    out.report.root_cause = BlockRootCause::PathCertMitm;
                                    out.report.tls_ok = Some(false);
                                    out.report.detail = direct_res.direct_err.or_else(|| {
                                        Some("TLS certificate verification failed".to_string())
                                    });
                                    solved = true;
                                } else if matches!(
                                    direct_res.l7_root_cause,
                                    BlockRootCause::ServiceRateLimited
                                        | BlockRootCause::ServiceOutage
                                        | BlockRootCause::ServiceAccessDenied
                                ) {
                                    apply_service_response_to_outcome(
                                        out,
                                        direct_res.l7_root_cause,
                                        direct_res.http_status,
                                        direct_res.retry_after,
                                        direct_res.direct_err.unwrap_or_else(|| {
                                            format!(
                                                "HTTP {}",
                                                direct_res.http_status.unwrap_or_default()
                                            )
                                        }),
                                    );
                                    solved = true;
                                } else if matches!(
                                    direct_res.l7_root_cause,
                                    BlockRootCause::ServiceGeoBlocked
                                        | BlockRootCause::ServiceWafChallenge
                                ) {
                                    out.needs_desync = false;
                                    out.needs_geo_ip_bypass = true;
                                    out.report.status = if direct_res.l7_root_cause
                                        == BlockRootCause::ServiceWafChallenge
                                    {
                                        ServiceCheckStatus::WafBlocked
                                    } else {
                                        ServiceCheckStatus::GeoBlocked
                                    };
                                    out.report.root_cause = direct_res.l7_root_cause;
                                    out.report.http_status = direct_res.http_status;
                                } else if direct_res.direct_tls_ok && direct_res.body_ok {
                                    out.edge_ip_override = Some(edge_sa.ip());
                                    if edge_sa.port() != spec.port {
                                        out.port_override = Some(edge_sa.port());
                                        out.report.port = edge_sa.port();
                                    }
                                    out.resolved_ip = Some(edge_sa.ip());
                                    out.needs_desync = false;
                                    out.needs_geo_ip_bypass = false;
                                    out.report.status = ServiceCheckStatus::OkDirect;
                                    out.report.resolved_ip = Some(edge_sa.ip().to_string());
                                    out.report.tcp_ok = true;
                                    out.report.tls_ok = Some(true);
                                    out.report.tls_rtt_ms = direct_res.tls_rtt_ms;
                                    out.report.http_status = direct_res.http_status;
                                    out.report.http_dpi_redirect = direct_res.http_dpi_redirect;
                                    out.report.body_probe_kb = direct_res.body_probe_kb;
                                    out.report.best_desync = None;
                                    out.report.root_cause = BlockRootCause::None;
                                    out.report.winning_method = Some(DomainStrategyMethod::Direct);
                                    out.report.detail =
                                        Some(format!("Direct TLS + L7 OK (edge {edge_sa})"));
                                    solved = true;
                                } else {
                                    out.needs_desync = true;
                                }
                            }
                        }
                    }
                }

                if !solved
                    && (out.needs_desync
                        || (learned_edge_override.is_some()
                            && out.report.status == ServiceCheckStatus::IpTcpBlocked))
                    && (out.resolved_ip.is_some()
                        || learned_edge_override.is_some()
                        || !out.ws_endpoints.is_empty())
                {
                    let wave_rem =
                        hard_deadline.saturating_duration_since(tokio::time::Instant::now());
                    if wave_rem >= Duration::from_millis(250) {
                        let verify_ip = learned_edge_override.map(|sa| sa.ip()).or(out.resolved_ip);
                        let verify_port = learned_edge_override
                            .map(|sa| sa.port())
                            .filter(|&p| p != spec.port)
                            .or(out.port_override);
                        let mode_to_verify = explicit_desync
                            .or_else(|| target_mode(req, spec))
                            .or(learned_desync)
                            .or(req.cached_desync_hint)
                            .unwrap_or(req.compat_profile.desync_mode);
                        let single_strat = [resolve_strategy(mode_to_verify, None)];
                        let wres = run_target_strategy_wave(
                            spec.clone(),
                            verify_ip,
                            out.ws_endpoints.clone(),
                            verify_port,
                            out.ws_request_path.clone(),
                            out.ws_target_hdr.clone(),
                            &single_strat,
                            1,
                            wave_rem.min(Duration::from_millis(2600)),
                            tls_timeout.min(wave_rem),
                            req.compat_profile.clone(),
                            Arc::clone(&sem),
                            Arc::clone(&protector),
                            Arc::clone(&cancel),
                        )
                        .await;
                        out.report.strategies.extend(wres.results);
                        if let Some((rc, http_status, retry_after, detail)) = wres.service_response
                        {
                            apply_service_response_to_outcome(
                                out,
                                rc,
                                http_status,
                                retry_after,
                                detail,
                            );
                            solved = true;
                        } else if let Some((strat, _rc, detail)) = wres.combo_geo_desync {
                            out.needs_desync = false;
                            out.needs_geo_ip_bypass = true;
                            out.combo_desync = Some(strat);
                            out.report.status = ServiceCheckStatus::BothPathAndGeoBlocked;
                            out.report.root_cause = BlockRootCause::BothPathAndService;
                            out.report.best_desync = Some(strategy_name(strat).to_string());
                            out.report.detail = Some(format!(
                                "DPI unlocked ({}) -> {detail}",
                                strategy_name(strat)
                            ));
                            solved = true;
                        } else if let Some(best) = pick_best_from_results_with_penalty(
                            &out.report.strategies,
                            &req.penalized_strategies,
                            penalty_scope(spec),
                        ) {
                            if let Some(ov) = learned_edge_override {
                                out.edge_ip_override = Some(ov.ip());
                                if ov.port() != spec.port {
                                    out.port_override = Some(ov.port());
                                }
                            }
                            out.report.status = ServiceCheckStatus::OkWithDesync;
                            out.report.best_desync = Some(best.clone());
                            out.report.winning_method = Some(if spec.check_ws_upgrade {
                                DomainStrategyMethod::TelegramWs
                            } else {
                                DomainStrategyMethod::DpiDesync
                            });
                            out.report.detail = Some(format!("Verified active strategy {best}"));
                            apply_winning_measurement(&mut out.report, &best, wres.endpoints);
                            solved = true;
                        }
                    }
                }

                if !solved
                    && spec.check_ws_upgrade
                    && spec.category == "telegram"
                    && (prefer_telegram_ws || req.compat_profile.telegram_cf_proxy_enabled)
                {
                    if let Some(ref relay_url) = req.compat_profile.telegram_ws_relay_url {
                        if let Some(relay_out) = probe_telegram_ws_relay_direct(
                            spec,
                            relay_url,
                            &working_doh,
                            &req.compat_profile,
                            Duration::from_millis(1200),
                            Duration::from_millis(1600),
                            tls_timeout,
                            Arc::clone(&protector),
                        )
                        .await
                        {
                            if matches!(
                                relay_out.report.status,
                                ServiceCheckStatus::OkDirect | ServiceCheckStatus::OkWithDesync
                            ) {
                                *out = relay_out;
                                solved = true;
                            }
                        }
                    }
                    if !solved && req.compat_profile.telegram_cf_proxy_enabled {
                        if let Some(cf_out) = probe_telegram_cf_proxy_direct(
                            spec,
                            &req.compat_profile,
                            &req.penalized_strategies,
                            tls_timeout,
                            protector.as_ref(),
                        )
                        .await
                        {
                            *out = cf_out;
                        }
                    }
                }

                let final_tok = match out.report.status {
                    ServiceCheckStatus::OkDirect => "ok_direct",
                    ServiceCheckStatus::OkWithDesync => "ok_desync",
                    ServiceCheckStatus::OkViaSmartDns => "ok_via_smart_dns",
                    ServiceCheckStatus::OkViaProxy => "ok_via_proxy",
                    ServiceCheckStatus::OkViaRelay => "ok_via_relay",
                    ServiceCheckStatus::ServiceUnavailable => "service_unavailable",
                    _ => "blocked",
                };
                emit_target_progress(
                    &progress,
                    "verify_only",
                    92,
                    started,
                    spec,
                    final_tok,
                    &out.report,
                );
            }
        } else if !cancel.load(Ordering::Relaxed) {
            for slot in &outcomes {
                if let Some((spec, out)) = slot.as_ref() {
                    emit_target_progress(
                        &progress,
                        "verify_only",
                        92,
                        started,
                        spec,
                        "blocked",
                        &out.report,
                    );
                }
            }
        }

        for slot in &mut outcomes {
            if let Some((_, out)) = slot.as_mut() {
                ensure_report_lock_diagnosis(out, whitelist_active);
            }
        }
        let targets: Vec<ServiceTargetReport> = outcomes
            .into_iter()
            .flatten()
            .map(|(_, out)| out.report)
            .collect();
        let mut summary = build_summary_with_context(
            base_internet_ok,
            whitelist_active,
            working_doh_labels,
            false,
            &targets,
            Vec::new(),
            &req.penalized_strategies,
        );
        let was_cancelled = cancel.load(Ordering::Relaxed);
        if was_cancelled {
            summary.verdict_code = "cancelled".to_string();
        }
        emit_stage_progress(
            &progress,
            if was_cancelled { "cancelled" } else { "done" },
            100,
            started,
            summary.recommended_strategy_label.as_deref(),
            Some(&summary.verdict_code),
        );
        return AvailabilityDiagReport {
            ok: !was_cancelled,
            mode: req.mode,
            elapsed_ms: started.elapsed().as_millis() as u32,
            summary,
            targets,
            error: if was_cancelled {
                Some("cancelled".to_string())
            } else {
                None
            },
        };
    }

    let mut pending_dpi_indices: Vec<usize> = outcomes
        .iter()
        .enumerate()
        .filter_map(|(idx, slot)| {
            slot.as_ref()
                .and_then(|(_, out)| out.needs_desync.then_some(idx))
        })
        .collect();

    // Stage 2b: try each target's own cached winner before the broad search.
    if req.cached_desync_hint.is_some() || !req.compat_profile.sni_strategy_map.is_empty() {
        let wave0_rem = hard_deadline
            .saturating_duration_since(tokio::time::Instant::now())
            .min(Duration::from_millis(2200));
        if !pending_dpi_indices.is_empty()
            && !cancel.load(Ordering::Relaxed)
            && !wave0_rem.is_zero()
        {
            emit_stage_progress(
                &progress,
                "wave0",
                36,
                started,
                None,
                Some("Testing hot winner strategy"),
            );
            let mut wave0_set = JoinSet::new();
            for &idx in &pending_dpi_indices {
                if let Some((spec, out)) = outcomes[idx].as_ref() {
                    let Some(hint) = cached_strategy(req, spec) else {
                        continue;
                    };
                    let wave_slice = [hint];
                    let spec_c = spec.clone();
                    let primary_ip = out.resolved_ip;
                    let ws_eps = out.ws_endpoints.clone();
                    let port_ov = out.port_override;
                    let ws_path_c = out.ws_request_path.clone();
                    let ws_hdr_c = out.ws_target_hdr.clone();
                    let compat_c = req.compat_profile.clone();
                    let sem_c = Arc::clone(&sem);
                    let prot_c = Arc::clone(&protector);
                    let cancel_c = Arc::clone(&cancel);
                    wave0_set.spawn(async move {
                        let wres = run_target_strategy_wave(
                            spec_c,
                            primary_ip,
                            ws_eps,
                            port_ov,
                            ws_path_c,
                            ws_hdr_c,
                            &wave_slice,
                            1,
                            wave0_rem,
                            tls_timeout,
                            compat_c,
                            sem_c,
                            prot_c,
                            cancel_c,
                        )
                        .await;
                        (idx, wres)
                    });
                }
            }
            while let Some(res) = wave0_set.join_next().await {
                if let Ok((idx, wres)) = res {
                    if let Some((spec, out)) = outcomes[idx].as_mut() {
                        out.report.strategies.extend(wres.results);
                        if let Some((rc, http_status, retry_after, detail)) = wres.service_response
                        {
                            apply_service_response_to_outcome(
                                out,
                                rc,
                                http_status,
                                retry_after,
                                detail,
                            );
                            emit_target_progress(
                                &progress,
                                "wave0",
                                40,
                                started,
                                spec,
                                "service_unavailable",
                                &out.report,
                            );
                        } else if let Some((strat, rc, detail)) = wres.combo_geo_desync {
                            out.needs_desync = false;
                            out.needs_geo_ip_bypass = true;
                            out.combo_desync = Some(strat);
                            out.report.status = ServiceCheckStatus::BothPathAndGeoBlocked;
                            out.report.root_cause = BlockRootCause::BothPathAndService;
                            out.report.best_desync = Some(strategy_name(strat).to_string());
                            out.report.detail = Some(format!(
                                "DPI unlocked ({}) -> {detail} ({rc:?})",
                                strategy_name(strat)
                            ));
                        } else if let Some(b) = pick_best_from_results_with_penalty(
                            &out.report.strategies,
                            &req.penalized_strategies,
                            penalty_scope(spec),
                        ) {
                            out.report.status = ServiceCheckStatus::OkWithDesync;
                            out.report.best_desync = Some(b.clone());
                            out.report.winning_method = Some(if spec.check_ws_upgrade {
                                DomainStrategyMethod::TelegramWs
                            } else {
                                DomainStrategyMethod::DpiDesync
                            });
                            out.report.detail = Some(format!("Bypassed with {b} (Wave 0)"));
                            out.needs_desync = false;
                            apply_winning_measurement(&mut out.report, &b, wres.endpoints);
                            emit_target_progress(
                                &progress,
                                "wave0",
                                40,
                                started,
                                spec,
                                "ok_desync",
                                &out.report,
                            );
                        }
                    }
                }
            }
            pending_dpi_indices.retain(|&idx| {
                outcomes[idx]
                    .as_ref()
                    .is_some_and(|(_, out)| out.needs_desync)
            });
        }
    }

    // Stage 3: Wave 1 core strategies for remaining DPI targets
    let wave1_rem = hard_deadline
        .saturating_duration_since(tokio::time::Instant::now())
        .min(Duration::from_millis(4500));
    if !pending_dpi_indices.is_empty() && !cancel.load(Ordering::Relaxed) && !wave1_rem.is_zero() {
        emit_stage_progress(&progress, "wave1", 42, started, None, None);

        let mut wave1_set = JoinSet::new();
        for &idx in &pending_dpi_indices {
            if let Some((spec, out)) = outcomes[idx].as_ref() {
                let wave1_filtered: Vec<DesyncStrategy> = WAVE1_STRATEGIES
                    .iter()
                    .copied()
                    .filter(|s| {
                        !is_strategy_penalized(
                            &req.penalized_strategies,
                            penalty_scope(spec),
                            strategy_name(*s),
                        )
                    })
                    .collect();
                if wave1_filtered.is_empty() {
                    continue;
                }
                let spec_c = spec.clone();
                let primary_ip = out.resolved_ip;
                let ws_eps = out.ws_endpoints.clone();
                let port_ov = out.port_override;
                let ws_path_c = out.ws_request_path.clone();
                let ws_hdr_c = out.ws_target_hdr.clone();
                let compat_c = req.compat_profile.clone();
                let sem_c = Arc::clone(&sem);
                let prot_c = Arc::clone(&protector);
                let cancel_c = Arc::clone(&cancel);
                wave1_set.spawn(async move {
                    let wres = run_target_strategy_wave(
                        spec_c,
                        primary_ip,
                        ws_eps,
                        port_ov,
                        ws_path_c,
                        ws_hdr_c,
                        &wave1_filtered,
                        2,
                        wave1_rem,
                        tls_timeout,
                        compat_c,
                        sem_c,
                        prot_c,
                        cancel_c,
                    )
                    .await;
                    (idx, wres)
                });
            }
        }

        let mut still_blocked = Vec::new();
        for &idx in &pending_dpi_indices {
            if let Some((spec, _)) = outcomes[idx].as_ref() {
                let all_w1_penalized = WAVE1_STRATEGIES.iter().all(|s| {
                    is_strategy_penalized(
                        &req.penalized_strategies,
                        penalty_scope(spec),
                        strategy_name(*s),
                    )
                });
                if all_w1_penalized {
                    still_blocked.push(idx);
                }
            }
        }
        let w1_total = pending_dpi_indices.len().max(1);
        let mut w1_done = 0usize;
        while let Some(res) = wave1_set.join_next().await {
            if let Ok((idx, wres)) = res {
                w1_done += 1;
                if let Some((spec, out)) = outcomes[idx].as_mut() {
                    out.report.strategies.extend(wres.results);
                    out.report
                        .strategies
                        .sort_by_key(|r| strategy_order_rank(&r.strategy));
                    if let Some((rc, http_status, retry_after, detail)) = wres.service_response {
                        apply_service_response_to_outcome(
                            out,
                            rc,
                            http_status,
                            retry_after,
                            detail,
                        );
                        emit_target_progress(
                            &progress,
                            "wave1",
                            42 + ((w1_done * 20) / w1_total) as u8,
                            started,
                            spec,
                            "service_unavailable",
                            &out.report,
                        );
                    } else if let Some((strat, _rc, detail)) = wres.combo_geo_desync {
                        out.needs_desync = false;
                        out.needs_geo_ip_bypass = true;
                        out.combo_desync = Some(strat);
                        out.report.status = ServiceCheckStatus::BothPathAndGeoBlocked;
                        out.report.root_cause = BlockRootCause::BothPathAndService;
                        out.report.best_desync = Some(strategy_name(strat).to_string());
                        out.report.detail = Some(format!(
                            "DPI unlocked ({}) -> {detail}",
                            strategy_name(strat)
                        ));
                        emit_target_progress(
                            &progress,
                            "wave1",
                            42 + ((w1_done * 20) / w1_total) as u8,
                            started,
                            spec,
                            "probing",
                            &out.report,
                        );
                    } else if let Some(ref b) = pick_best_from_results_with_penalty(
                        &out.report.strategies,
                        &req.penalized_strategies,
                        penalty_scope(spec),
                    ) {
                        out.report.status = ServiceCheckStatus::OkWithDesync;
                        out.report.best_desync = Some(b.clone());
                        out.report.winning_method = Some(if spec.check_ws_upgrade {
                            DomainStrategyMethod::TelegramWs
                        } else {
                            DomainStrategyMethod::DpiDesync
                        });
                        out.report.detail = Some(format!("Bypassed with {b}"));
                        out.needs_desync = false;
                        apply_winning_measurement(&mut out.report, b, wres.endpoints);
                        emit_target_progress(
                            &progress,
                            "wave1",
                            42 + ((w1_done * 20) / w1_total) as u8,
                            started,
                            spec,
                            "ok_desync",
                            &out.report,
                        );
                    } else {
                        still_blocked.push(idx);
                        emit_target_progress(
                            &progress,
                            "wave1",
                            42 + ((w1_done * 20) / w1_total) as u8,
                            started,
                            spec,
                            "probing",
                            &out.report,
                        );
                    }
                }
            }
        }
        pending_dpi_indices = still_blocked;
    }

    // For Telegram, a passing WebSocket gateway legitimately bypasses raw DC IP blocks.
    // For all other services (e.g., YouTube Web + YouTube App API), never skip Wave 2 for a
    // still-blocked endpoint just because a sibling endpoint passed Wave 1.
    let telegram_ws_passing = outcomes.iter().flatten().any(|(spec, out)| {
        spec.category == "telegram"
            && spec.check_ws_upgrade
            && matches!(
                out.report.status,
                ServiceCheckStatus::OkDirect | ServiceCheckStatus::OkWithDesync
            )
    });
    if telegram_ws_passing {
        pending_dpi_indices.retain(|&idx| {
            outcomes[idx]
                .as_ref()
                .is_some_and(|(spec, _)| spec.category != "telegram")
        });
    }

    // Stage 4: Wave 2 deep custom, hybrid & fake-TTL strategies ONLY for still-blocked DPI categories
    let wave2_rem = hard_deadline.saturating_duration_since(tokio::time::Instant::now());
    if !pending_dpi_indices.is_empty()
        && !cancel.load(Ordering::Relaxed)
        && wave2_rem >= Duration::from_millis(600)
    {
        emit_stage_progress(&progress, "wave2", 64, started, None, None);

        let wave2_budget = wave2_rem.min(Duration::from_millis(7500));
        let mut wave2_set = JoinSet::new();
        for &idx in &pending_dpi_indices {
            if let Some((spec, out)) = outcomes[idx].as_ref() {
                let wave2_list = order_wave2_by_family_health(
                    &WAVE2_STRATEGIES,
                    &out.report.strategies,
                    &req.penalized_strategies,
                    penalty_scope(spec),
                );
                let spec_c = spec.clone();
                let primary_ip = out.resolved_ip;
                let ws_eps = out.ws_endpoints.clone();
                let port_ov = out.port_override;
                let ws_path_c = out.ws_request_path.clone();
                let ws_hdr_c = out.ws_target_hdr.clone();
                let compat_c = req.compat_profile.clone();
                let sem_c = Arc::clone(&sem);
                let prot_c = Arc::clone(&protector);
                let cancel_c = Arc::clone(&cancel);
                wave2_set.spawn(async move {
                    let wres = run_target_strategy_wave(
                        spec_c,
                        primary_ip,
                        ws_eps,
                        port_ov,
                        ws_path_c,
                        ws_hdr_c,
                        &wave2_list,
                        1,
                        wave2_budget,
                        tls_timeout,
                        compat_c,
                        sem_c,
                        prot_c,
                        cancel_c,
                    )
                    .await;
                    (idx, wres)
                });
            }
        }

        let w2_total = pending_dpi_indices.len().max(1);
        let mut w2_done = 0usize;
        while let Some(res) = wave2_set.join_next().await {
            if let Ok((idx, wres)) = res {
                w2_done += 1;
                if let Some((spec, out)) = outcomes[idx].as_mut() {
                    out.report.strategies.extend(wres.results);
                    out.report
                        .strategies
                        .sort_by_key(|r| strategy_order_rank(&r.strategy));
                    if let Some((rc, http_status, retry_after, detail)) = wres.service_response {
                        apply_service_response_to_outcome(
                            out,
                            rc,
                            http_status,
                            retry_after,
                            detail,
                        );
                        emit_target_progress(
                            &progress,
                            "wave2",
                            64 + ((w2_done * 16) / w2_total) as u8,
                            started,
                            spec,
                            "service_unavailable",
                            &out.report,
                        );
                    } else if let Some((strat, _rc, detail)) = wres.combo_geo_desync {
                        out.needs_desync = false;
                        out.needs_geo_ip_bypass = true;
                        out.combo_desync = Some(strat);
                        out.report.status = ServiceCheckStatus::BothPathAndGeoBlocked;
                        out.report.root_cause = BlockRootCause::BothPathAndService;
                        out.report.best_desync = Some(strategy_name(strat).to_string());
                        out.report.detail = Some(format!(
                            "DPI unlocked ({}) -> {detail}",
                            strategy_name(strat)
                        ));
                        emit_target_progress(
                            &progress,
                            "wave2",
                            64 + ((w2_done * 16) / w2_total) as u8,
                            started,
                            spec,
                            "probing",
                            &out.report,
                        );
                    } else if let Some(ref b) = pick_best_from_results_with_penalty(
                        &out.report.strategies,
                        &req.penalized_strategies,
                        penalty_scope(spec),
                    ) {
                        out.report.status = ServiceCheckStatus::OkWithDesync;
                        out.report.best_desync = Some(b.clone());
                        out.report.winning_method = Some(if spec.check_ws_upgrade {
                            DomainStrategyMethod::TelegramWs
                        } else {
                            DomainStrategyMethod::DpiDesync
                        });
                        out.report.detail = Some(format!("Bypassed with {b}"));
                        out.needs_desync = false;
                        apply_winning_measurement(&mut out.report, b, wres.endpoints);
                        emit_target_progress(
                            &progress,
                            "wave2",
                            64 + ((w2_done * 16) / w2_total) as u8,
                            started,
                            spec,
                            "ok_desync",
                            &out.report,
                        );
                    } else {
                        // Also allow Stage 3 Smart DNS / Proxy / Relay fallback if path blocked even after Wave 2
                        if !spec.strategy_chain.is_empty() && base_internet_ok {
                            out.needs_geo_ip_bypass = true;
                        }
                        emit_target_progress(
                            &progress,
                            "wave2",
                            64 + ((w2_done * 16) / w2_total) as u8,
                            started,
                            spec,
                            "blocked",
                            &out.report,
                        );
                    }
                }
            }
        }
    }

    // Alternate-prefix IP retry for non-WS TLS targets still blocked after Wave 2
    let alt_ip_rem = hard_deadline.saturating_duration_since(tokio::time::Instant::now());
    if base_internet_ok
        && !cancel.load(Ordering::Relaxed)
        && alt_ip_rem >= Duration::from_millis(1200)
    {
        let doh_tuples: Vec<(SocketAddr, &str, &str)> = working_doh
            .iter()
            .map(|d| (d.addr, d.host, d.path))
            .collect();
        for slot in &mut outcomes {
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            let rem = hard_deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem < Duration::from_millis(1200) {
                break;
            }
            let Some((spec, out)) = slot.as_mut() else {
                continue;
            };
            if spec.check_ws_upgrade
                || !spec.is_tls
                || !matches!(
                    out.report.status,
                    ServiceCheckStatus::DpiTlsBlock
                        | ServiceCheckStatus::DpiThrottle16k
                        | ServiceCheckStatus::IpTcpBlocked
                )
            {
                continue;
            }

            let mut excluded = Vec::new();
            if let Some(ip) = out.resolved_ip {
                excluded.push(ip);
            }
            let mut found_alt: Option<(IpAddr, tokio::net::TcpStream, u32)> = None;
            for &cand in out.alt_ips.iter().take(2) {
                let tcp_started = Instant::now();
                match connect_tcp_protected(
                    SocketAddr::new(cand, spec.port),
                    Duration::from_millis(1400),
                    protector.as_ref(),
                    true,
                )
                .await
                {
                    Ok(s) => {
                        found_alt = Some((cand, s, tcp_started.elapsed().as_millis() as u32));
                        break;
                    }
                    Err(_) => excluded.push(cand),
                }
            }
            if found_alt.is_none() && is_whatsapp_mmx_eligible_host(&spec.host) {
                if let Some(vip) = discover_reachable_whatsapp_vip_ip(
                    &excluded,
                    spec.port,
                    &doh_tuples,
                    Duration::from_millis(1600),
                    Arc::clone(&protector),
                )
                .await
                {
                    let tcp_started = Instant::now();
                    if let Ok(s) = connect_tcp_protected(
                        SocketAddr::new(vip, spec.port),
                        Duration::from_millis(1400),
                        protector.as_ref(),
                        true,
                    )
                    .await
                    {
                        found_alt = Some((vip, s, tcp_started.elapsed().as_millis() as u32));
                    }
                }
            } else if found_alt.is_none() && is_google_gfe_eligible_host(&spec.host) {
                if let Some(blocked_ip) = out.resolved_ip {
                    if let Some(gfe_ip) = discover_reachable_google_gfe_ip(
                        blocked_ip,
                        spec.port,
                        &doh_tuples,
                        Duration::from_millis(1600),
                        Arc::clone(&protector),
                    )
                    .await
                    {
                        let tcp_started = Instant::now();
                        if let Ok(s) = connect_tcp_protected(
                            SocketAddr::new(gfe_ip, spec.port),
                            Duration::from_millis(1400),
                            protector.as_ref(),
                            true,
                        )
                        .await
                        {
                            found_alt = Some((gfe_ip, s, tcp_started.elapsed().as_millis() as u32));
                        }
                    }
                }
            }
            let mut cand_edge_ip: Option<IpAddr> = None;
            let mut cand_port_override: Option<u16> = None;
            let mut cand_used_cf_edge = false;
            if found_alt.is_none()
                && (is_cloudflare_discord_eligible_host(&spec.host)
                    || out.resolved_ip.is_some_and(is_cloudflare_ip))
            {
                let cf_edges = discover_reachable_cloudflare_edge(
                    out.resolved_ip,
                    &CLOUDFLARE_ALT_HTTPS_PORTS,
                    Duration::from_millis(1200),
                    Arc::clone(&protector),
                )
                .await;
                for edge in cf_edges.into_iter().take(2) {
                    let tcp_started = Instant::now();
                    if let Ok(s) = connect_tcp_protected(
                        edge,
                        Duration::from_millis(1400),
                        protector.as_ref(),
                        true,
                    )
                    .await
                    {
                        cand_edge_ip = Some(edge.ip());
                        cand_used_cf_edge = true;
                        if edge.port() != spec.port {
                            cand_port_override = Some(edge.port());
                        }
                        found_alt = Some((edge.ip(), s, tcp_started.elapsed().as_millis() as u32));
                        break;
                    }
                }
            }

            let Some((alt_ip, tcp_stream, alt_tcp_rtt)) = found_alt else {
                continue;
            };
            let direct_res = probe_direct_tls_and_l7(tcp_stream, spec, tls_timeout).await;
            if direct_res.cert_mitm {
                out.needs_desync = false;
                out.needs_geo_ip_bypass = false;
                out.report.status = ServiceCheckStatus::CertMitm;
                out.report.root_cause = BlockRootCause::PathCertMitm;
                out.report.tls_ok = Some(false);
                out.report.detail = direct_res
                    .direct_err
                    .or_else(|| Some("TLS certificate verification failed".to_string()));
                continue;
            }
            if matches!(
                direct_res.l7_root_cause,
                BlockRootCause::ServiceRateLimited
                    | BlockRootCause::ServiceOutage
                    | BlockRootCause::ServiceAccessDenied
            ) {
                apply_service_response_to_outcome(
                    out,
                    direct_res.l7_root_cause,
                    direct_res.http_status,
                    direct_res.retry_after,
                    direct_res.direct_err.unwrap_or_else(|| {
                        format!("HTTP {}", direct_res.http_status.unwrap_or_default())
                    }),
                );
                continue;
            }
            if matches!(
                direct_res.l7_root_cause,
                BlockRootCause::ServiceGeoBlocked | BlockRootCause::ServiceWafChallenge
            ) {
                out.needs_desync = false;
                out.needs_geo_ip_bypass = true;
                out.report.status =
                    if direct_res.l7_root_cause == BlockRootCause::ServiceWafChallenge {
                        ServiceCheckStatus::WafBlocked
                    } else {
                        ServiceCheckStatus::GeoBlocked
                    };
                out.report.root_cause = direct_res.l7_root_cause;
                out.report.http_status = direct_res.http_status;
                continue;
            }
            if direct_res.direct_tls_ok && direct_res.body_ok {
                if let Some(eip) = cand_edge_ip {
                    out.edge_ip_override = Some(eip);
                    out.used_cf_edge = cand_used_cf_edge;
                }
                if let Some(ep) = cand_port_override {
                    out.port_override = Some(ep);
                    out.report.port = ep;
                }
                out.resolved_ip = Some(alt_ip);
                out.needs_desync = false;
                out.needs_geo_ip_bypass = false;
                out.report.status = ServiceCheckStatus::OkDirect;
                out.report.resolved_ip = Some(alt_ip.to_string());
                out.report.tcp_ok = true;
                out.report.tcp_rtt_ms = Some(alt_tcp_rtt);
                out.report.tls_ok = Some(true);
                out.report.tls_rtt_ms = direct_res.tls_rtt_ms;
                out.report.http_status = direct_res.http_status;
                out.report.http_dpi_redirect = direct_res.http_dpi_redirect;
                out.report.body_probe_kb = direct_res.body_probe_kb;
                out.report.best_desync = None;
                out.report.root_cause = BlockRootCause::None;
                out.report.winning_method = Some(DomainStrategyMethod::Direct);
                out.report.detail = Some(format!("Direct TLS + L7 OK (alt IP {alt_ip})"));
                emit_target_progress(
                    &progress,
                    "alt_ip",
                    81,
                    started,
                    spec,
                    "ok_direct",
                    &out.report,
                );
                continue;
            }

            let wave1_filtered: Vec<DesyncStrategy> = WAVE1_STRATEGIES
                .iter()
                .copied()
                .filter(|s| {
                    !is_strategy_penalized(
                        &req.penalized_strategies,
                        penalty_scope(spec),
                        strategy_name(*s),
                    )
                })
                .collect();
            if wave1_filtered.is_empty() {
                continue;
            }
            let wres = run_target_strategy_wave(
                spec.clone(),
                Some(alt_ip),
                Vec::new(),
                cand_port_override.or(out.port_override),
                None,
                None,
                &wave1_filtered,
                1,
                rem.min(Duration::from_millis(3500)),
                tls_timeout.min(rem),
                req.compat_profile.clone(),
                Arc::clone(&sem),
                Arc::clone(&protector),
                Arc::clone(&cancel),
            )
            .await;
            let alt_best = pick_best_from_results_with_penalty(
                &wres.results,
                &req.penalized_strategies,
                penalty_scope(spec),
            );
            out.report.strategies.extend(wres.results);
            out.report
                .strategies
                .sort_by_key(|r| strategy_order_rank(&r.strategy));
            if let Some((rc, http_status, retry_after, detail)) = wres.service_response {
                apply_service_response_to_outcome(out, rc, http_status, retry_after, detail);
            } else if let Some((strat, _rc, detail)) = wres.combo_geo_desync {
                out.needs_desync = false;
                out.needs_geo_ip_bypass = true;
                out.combo_desync = Some(strat);
                out.report.status = ServiceCheckStatus::BothPathAndGeoBlocked;
                out.report.root_cause = BlockRootCause::BothPathAndService;
                out.report.best_desync = Some(strategy_name(strat).to_string());
                out.report.detail = Some(format!(
                    "DPI unlocked ({}) -> {detail}",
                    strategy_name(strat)
                ));
            } else if let Some(b) = alt_best {
                if let Some(eip) = cand_edge_ip {
                    out.edge_ip_override = Some(eip);
                    out.used_cf_edge = cand_used_cf_edge;
                }
                if let Some(ep) = cand_port_override {
                    out.port_override = Some(ep);
                    out.report.port = ep;
                }
                out.resolved_ip = Some(alt_ip);
                out.needs_desync = false;
                out.needs_geo_ip_bypass = false;
                out.report.status = ServiceCheckStatus::OkWithDesync;
                out.report.resolved_ip = Some(alt_ip.to_string());
                out.report.tcp_ok = true;
                out.report.tcp_rtt_ms = Some(alt_tcp_rtt);
                out.report.best_desync = Some(b.clone());
                out.report.root_cause = BlockRootCause::None;
                out.report.winning_method = Some(if spec.check_ws_upgrade {
                    DomainStrategyMethod::TelegramWs
                } else {
                    DomainStrategyMethod::DpiDesync
                });
                out.report.detail = Some(format!("Bypassed with {b} (alt IP {alt_ip})"));
                apply_winning_measurement(&mut out.report, &b, wres.endpoints);
                emit_target_progress(
                    &progress,
                    "alt_ip",
                    81,
                    started,
                    spec,
                    "ok_desync",
                    &out.report,
                );
            }
        }
    }

    // Telegram WS Relay + CF Proxy fallbacks when direct gateways failed even after Wave 1 + Wave 2
    if let Some(ref relay_url) = req.compat_profile.telegram_ws_relay_url {
        if base_internet_ok && !cancel.load(Ordering::Relaxed) {
            for slot in &mut outcomes {
                let tg_rem = hard_deadline.saturating_duration_since(tokio::time::Instant::now());
                if cancel.load(Ordering::Relaxed) || tg_rem < Duration::from_millis(300) {
                    break;
                }
                let Some((spec, out)) = slot.as_mut() else {
                    continue;
                };
                if !spec.check_ws_upgrade
                    || spec.category != "telegram"
                    || out.ws_request_path.is_some()
                    || stop_route_search(out.report.status)
                    || matches!(
                        out.report.status,
                        ServiceCheckStatus::OkDirect | ServiceCheckStatus::OkWithDesync
                    )
                {
                    continue;
                }
                if let Some(mut relay_out) = probe_telegram_ws_relay_direct(
                    spec,
                    relay_url,
                    &working_doh,
                    &req.compat_profile,
                    Duration::from_millis(1200),
                    Duration::from_millis(1600),
                    tls_timeout,
                    Arc::clone(&protector),
                )
                .await
                {
                    if relay_out.needs_desync && !relay_out.ws_endpoints.is_empty() {
                        let wres = run_target_strategy_wave(
                            spec.clone(),
                            relay_out.resolved_ip,
                            relay_out.ws_endpoints.clone(),
                            relay_out.port_override,
                            relay_out.ws_request_path.clone(),
                            relay_out.ws_target_hdr.clone(),
                            &WAVE1_STRATEGIES,
                            1,
                            Duration::from_millis(2600),
                            tls_timeout,
                            req.compat_profile.clone(),
                            Arc::clone(&sem),
                            Arc::clone(&protector),
                            Arc::clone(&cancel),
                        )
                        .await;
                        relay_out.report.strategies.extend(wres.results);
                        if let Some(b) = pick_best_from_results_with_penalty(
                            &relay_out.report.strategies,
                            &req.penalized_strategies,
                            penalty_scope(spec),
                        ) {
                            relay_out.report.status = ServiceCheckStatus::OkWithDesync;
                            relay_out.report.best_desync = Some(b.clone());
                            relay_out.report.winning_method =
                                Some(DomainStrategyMethod::TelegramWs);
                            relay_out.report.detail = Some(format!("WS Relay bypassed with {b}"));
                            relay_out.needs_desync = false;
                            apply_winning_measurement(&mut relay_out.report, &b, wres.endpoints);
                        }
                    }
                    if matches!(
                        relay_out.report.status,
                        ServiceCheckStatus::OkDirect | ServiceCheckStatus::OkWithDesync
                    ) {
                        *out = relay_out;
                    }
                }
            }
        }
    }

    if req.compat_profile.telegram_cf_proxy_enabled
        && base_internet_ok
        && !cancel.load(Ordering::Relaxed)
    {
        for slot in &mut outcomes {
            let cf_rem = hard_deadline.saturating_duration_since(tokio::time::Instant::now());
            if cancel.load(Ordering::Relaxed) || cf_rem < Duration::from_millis(300) {
                break;
            }
            let Some((spec, out)) = slot.as_mut() else {
                continue;
            };
            if !spec.check_ws_upgrade
                || spec.category != "telegram"
                || stop_route_search(out.report.status)
                || matches!(
                    out.report.status,
                    ServiceCheckStatus::OkDirect | ServiceCheckStatus::OkWithDesync
                )
            {
                continue;
            }
            if let Some(cf_out) = probe_telegram_cf_proxy_direct(
                spec,
                &req.compat_profile,
                &req.penalized_strategies,
                tls_timeout,
                protector.as_ref(),
            )
            .await
            {
                emit_target_progress(
                    &progress,
                    "cf_proxy",
                    82,
                    started,
                    spec,
                    "ok_desync",
                    &cf_out.report,
                );
                *out = cf_out;
            }
        }
    }

    // Stage 5: 3-Layer Lock-Picker — compose external Proxy / WSS Relay (Layer 3)
    // atop clean-edge IP/port override (Layer 1) and outer DPI desync cascade (Layer 2).
    let working_smart_dns_labels: Vec<String> = Vec::new();
    let geo_indices: Vec<usize> = outcomes
        .iter()
        .enumerate()
        .filter_map(|(idx, slot)| {
            slot.as_ref().and_then(|(spec, out)| {
                let is_passing = matches!(
                    out.report.status,
                    ServiceCheckStatus::OkDirect
                        | ServiceCheckStatus::OkWithDesync
                        | ServiceCheckStatus::OkViaSmartDns
                        | ServiceCheckStatus::OkViaProxy
                        | ServiceCheckStatus::OkViaRelay
                );
                let eligible_status = out.needs_geo_ip_bypass
                    || whitelist_active
                    || matches!(
                        out.report.status,
                        ServiceCheckStatus::IpTcpBlocked
                            | ServiceCheckStatus::DpiTlsBlock
                            | ServiceCheckStatus::DpiThrottle16k
                            | ServiceCheckStatus::DnsBlocked
                            | ServiceCheckStatus::GeoBlocked
                            | ServiceCheckStatus::WafBlocked
                            | ServiceCheckStatus::BothPathAndGeoBlocked
                    );
                (!is_passing
                    && !stop_route_search(out.report.status)
                    && eligible_status
                    && spec.is_tls)
                    .then_some(idx)
            })
        })
        .collect();

    let stage5_rem = hard_deadline.saturating_duration_since(tokio::time::Instant::now());
    if !geo_indices.is_empty()
        && base_internet_ok
        && !cancel.load(Ordering::Relaxed)
        && stage5_rem >= Duration::from_millis(600)
    {
        emit_stage_progress(
            &progress,
            "external_nodes",
            84,
            started,
            None,
            Some("Composing layered bypass (L1 edge + L2 desync + L3 node)"),
        );

        let doh_tuples: Vec<(SocketAddr, &str, &str)> = working_doh
            .iter()
            .map(|d| (d.addr, d.host, d.path))
            .collect();

        // 5a. Probe User Proxy / WSS Relay where profile chain allows them
        let mut ext_nodes = req.external_nodes.clone();
        ext_nodes.sort_by_key(|n| n.priority);

        for &idx in &geo_indices {
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            let Some((spec, out)) = outcomes[idx].as_mut() else {
                continue;
            };
            let allows_proxy = spec
                .strategy_chain
                .contains(&DomainStrategyMethod::UserProxy);
            let allows_relay = spec
                .strategy_chain
                .contains(&DomainStrategyMethod::WssRelay);
            if (allows_proxy || allows_relay) && !ext_nodes.is_empty() {
                let l7 = spec.l7_spec.clone().unwrap_or_else(|| L7ProbeSpec {
                    http_path: "/".to_string(),
                    ok_http_statuses: Vec::new(),
                    geo_block_markers: Vec::new(),
                    check_geo_block: false,
                    check_body_20kb: spec.check_body_probe,
                });
                let mut saw_outer_dpi = false;
                let mut saw_target_block: Option<&'static str> = None;
                let mut saw_proxy_auth: Option<String> = None;
                for node in &ext_nodes {
                    let s5_rem =
                        hard_deadline.saturating_duration_since(tokio::time::Instant::now());
                    if !node.enabled
                        || cancel.load(Ordering::Relaxed)
                        || s5_rem < Duration::from_millis(300)
                    {
                        continue;
                    }
                    let is_relay = matches!(
                        node.kind,
                        NodeKind::WssRelay(_)
                            | NodeKind::XhttpRelay(_)
                            | NodeKind::XdriveRelay(_)
                            | NodeKind::WasmTransport(_)
                            | NodeKind::ProxyPool(_)
                            | NodeKind::DnsTunnel(_)
                            | NodeKind::Vless(_)
                            | NodeKind::Hysteria2(_)
                            | NodeKind::Warp(_)
                            | NodeKind::TrustTunnel(_)
                            | NodeKind::AnyTls(_)
                            | NodeKind::TurnRelay(_)
                            | NodeKind::WebRtcSfu(_)
                    );
                    let is_proxy = matches!(
                        node.kind,
                        NodeKind::Socks5(_) | NodeKind::HttpProxy(_) | NodeKind::HttpsProxy(_)
                    );
                    if (is_relay && !allows_relay)
                        || (is_proxy && !allows_proxy)
                        || (!is_relay && !is_proxy)
                    {
                        continue;
                    }
                    let s5_budget = s5_rem.min(Duration::from_millis(2600));
                    match tokio::time::timeout(
                        s5_budget,
                        probe_target_via_external_node_layered(
                            node,
                            secrets,
                            &doh_tuples,
                            &req.compat_profile,
                            &spec.host,
                            spec.port,
                            &l7,
                            None,
                            None,
                            true,
                            true,
                            s5_budget,
                            Arc::clone(&protector),
                        ),
                    )
                    .await
                    .unwrap_or_else(|_| {
                        Err(ExternalProbeError::OuterUnreachable(
                            "probe_timeout".to_string(),
                        ))
                    }) {
                        Ok(ext_ok) => {
                            let used_relay = ext_ok.used_relay;
                            let rtt_ms = ext_ok.rtt_ms;
                            let mut state = out.report.lock_diagnosis.clone().unwrap_or_default();
                            if whitelist_active
                                || out.used_cf_edge
                                || ext_ok.used_cf_edge
                                || ext_ok.used_edge_ip.is_some()
                            {
                                state.whitelist_blocked = true;
                                if let (Some(eip), Some(eport)) =
                                    (ext_ok.used_edge_ip, ext_ok.used_edge_port)
                                {
                                    out.edge_ip_override = Some(eip);
                                    out.port_override = Some(eport);
                                    out.used_cf_edge = ext_ok.used_cf_edge;
                                    state.whitelist_bypass = Some(format!(
                                        "{}:{}",
                                        if ext_ok.used_cf_edge {
                                            "cf_clean_edge"
                                        } else {
                                            "edge"
                                        },
                                        SocketAddr::new(eip, eport)
                                    ));
                                }
                            }
                            if saw_outer_dpi
                                || out.combo_desync.is_some()
                                || ext_ok.used_outer_desync.is_some()
                                || matches!(
                                    out.report.status,
                                    ServiceCheckStatus::DpiTlsBlock
                                        | ServiceCheckStatus::DpiThrottle16k
                                        | ServiceCheckStatus::BothPathAndGeoBlocked
                                )
                            {
                                state.tspu_blocked = true;
                                state.tspu_kind.get_or_insert_with(|| {
                                    if out.report.status == ServiceCheckStatus::DpiThrottle16k {
                                        "throttle_16k".to_string()
                                    } else {
                                        "tls_sni".to_string()
                                    }
                                });
                                if let Some(outer_strat) = ext_ok.used_outer_desync {
                                    out.outer_desync = Some(outer_strat);
                                    state.tspu_bypass =
                                        Some(strategy_name(outer_strat).to_string());
                                } else {
                                    let pfx = if used_relay { "wss_relay" } else { "proxy" };
                                    state.tspu_bypass = Some(format!("{pfx}:{}", node.id));
                                }
                            }
                            let prefix = if used_relay { "wss_relay" } else { "proxy" };
                            if let Some(kind) = saw_target_block {
                                state.target_site_blocked = true;
                                state.target_site_kind = Some(kind.to_string());
                                state.target_site_bypass = Some(format!("{prefix}:{}", node.id));
                            } else if matches!(
                                out.report.status,
                                ServiceCheckStatus::GeoBlocked
                                    | ServiceCheckStatus::WafBlocked
                                    | ServiceCheckStatus::BothPathAndGeoBlocked
                            ) {
                                state.target_site_blocked = true;
                                state.target_site_kind.get_or_insert_with(|| {
                                    if out.report.status == ServiceCheckStatus::WafBlocked {
                                        "waf_challenge".to_string()
                                    } else {
                                        "geo_block".to_string()
                                    }
                                });
                                state.target_site_bypass = Some(format!("{prefix}:{}", node.id));
                            }
                            state.unlocked = true;
                            out.report.lock_diagnosis = Some(state.clone());
                            out.report.status = if used_relay {
                                ServiceCheckStatus::OkViaRelay
                            } else {
                                ServiceCheckStatus::OkViaProxy
                            };
                            out.report.winning_method = Some(if used_relay {
                                DomainStrategyMethod::WssRelay
                            } else {
                                DomainStrategyMethod::UserProxy
                            });
                            out.report.proxy_node_id = Some(node.id.clone());
                            out.report.tls_rtt_ms = Some(rtt_ms);
                            out.report.best_desync = Some(node.name.clone());
                            out.report.detail =
                                Some(format_lock_stack_detail(&state, &node.name, rtt_ms));
                            emit_target_progress(
                                &progress,
                                "external_nodes",
                                88,
                                started,
                                spec,
                                "ok_desync",
                                &out.report,
                            );
                            break;
                        }
                        Err(ExternalProbeError::OuterAuth(msg)) => {
                            saw_proxy_auth.get_or_insert(msg);
                        }
                        Err(ExternalProbeError::OuterTlsOrDpi(_)) => {
                            saw_outer_dpi = true;
                        }
                        Err(ExternalProbeError::InnerGeoBlocked(_)) => {
                            saw_target_block = Some("geo_block");
                        }
                        Err(ExternalProbeError::InnerWafBlocked(_)) => {
                            saw_target_block = Some("waf_challenge");
                        }
                        Err(ExternalProbeError::InnerServiceResponse {
                            http_status,
                            retry_after,
                            root_cause,
                            detail,
                        }) => {
                            apply_service_response_to_outcome(
                                out,
                                root_cause,
                                http_status,
                                retry_after,
                                detail,
                            );
                            emit_target_progress(
                                &progress,
                                "external_nodes",
                                88,
                                started,
                                spec,
                                "service_unavailable",
                                &out.report,
                            );
                            break;
                        }
                        Err(
                            ExternalProbeError::OuterUnreachable(_)
                            | ExternalProbeError::InnerOther(_),
                        ) => {}
                    }
                }
                if !matches!(
                    out.report.status,
                    ServiceCheckStatus::OkViaProxy
                        | ServiceCheckStatus::OkViaRelay
                        | ServiceCheckStatus::ServiceUnavailable
                ) {
                    if let Some(auth_msg) = saw_proxy_auth {
                        out.report.status = ServiceCheckStatus::ServiceUnavailable;
                        out.report.root_cause = BlockRootCause::ServiceAccessDenied;
                        out.report.http_status = Some(407);
                        out.report.detail = Some(auth_msg);
                        emit_target_progress(
                            &progress,
                            "external_nodes",
                            88,
                            started,
                            spec,
                            "service_unavailable",
                            &out.report,
                        );
                    }
                }
                if !matches!(
                    out.report.status,
                    ServiceCheckStatus::OkViaProxy
                        | ServiceCheckStatus::OkViaRelay
                        | ServiceCheckStatus::ServiceUnavailable
                ) && (saw_outer_dpi || saw_target_block.is_some())
                {
                    let mut state = out.report.lock_diagnosis.clone().unwrap_or_default();
                    if saw_outer_dpi {
                        state.tspu_blocked = true;
                        state.tspu_kind.get_or_insert_with(|| "tls_sni".to_string());
                    }
                    if let Some(kind) = saw_target_block {
                        state.target_site_blocked = true;
                        state.target_site_kind = Some(kind.to_string());
                    }
                    out.report.lock_diagnosis = Some(state);
                }
            }
        }
    }

    let was_cancelled = cancel.load(Ordering::Relaxed);
    let final_stage = if was_cancelled { "cancelled" } else { "done" };
    if !was_cancelled {
        for (spec, out) in outcomes.iter().flatten() {
            let is_passing = matches!(
                out.report.status,
                ServiceCheckStatus::OkDirect
                    | ServiceCheckStatus::OkWithDesync
                    | ServiceCheckStatus::OkViaSmartDns
                    | ServiceCheckStatus::OkViaProxy
                    | ServiceCheckStatus::OkViaRelay
            );
            if !is_passing {
                let tok = if out.report.status == ServiceCheckStatus::ServiceUnavailable {
                    "service_unavailable"
                } else {
                    "blocked"
                };
                emit_target_progress(&progress, final_stage, 98, started, spec, tok, &out.report);
            }
        }
    }

    for slot in &mut outcomes {
        if let Some((_, out)) = slot.as_mut() {
            ensure_report_lock_diagnosis(out, whitelist_active);
        }
    }
    let targets: Vec<ServiceTargetReport> = outcomes
        .into_iter()
        .flatten()
        .map(|(_, out)| out.report)
        .collect();

    // Absence of a verified response cannot prove a network-wide UDP restriction.
    let quic_blocked = false;

    let mut summary = build_summary_with_context(
        base_internet_ok,
        whitelist_active,
        working_doh_labels,
        quic_blocked,
        &targets,
        working_smart_dns_labels,
        &req.penalized_strategies,
    );
    if was_cancelled {
        summary.verdict_code = "cancelled".to_string();
    }
    emit_stage_progress(
        &progress,
        final_stage,
        100,
        started,
        summary.recommended_strategy_label.as_deref(),
        Some(&summary.verdict_code),
    );

    AvailabilityDiagReport {
        ok: !was_cancelled,
        mode: req.mode,
        elapsed_ms: started.elapsed().as_millis() as u32,
        summary,
        targets,
        error: if was_cancelled {
            Some("cancelled".to_string())
        } else {
            None
        },
    }
}

/// Runs fast, staged parallel availability and DPI diagnostics without progress callbacks.
pub async fn run_availability_diagnostics(
    req: &AvailabilityDiagRequest,
    protector: SharedProtector,
) -> AvailabilityDiagReport {
    run_availability_diagnostics_with_progress(
        req,
        protector,
        None,
        Arc::new(AtomicBool::new(false)),
    )
    .await
}

/// Default exploration rate (8%, inside the 5–10% Offline RL budget) for Strategy IR mutations.
pub const DEFAULT_EXPLORATION_RATE_PCT: u8 = 8;

/// Selects a validated Strategy IR exploration mutation with `exploration_rate_pct` probability (5–10%).
pub fn select_exploration_ir_candidate(
    base_strategy: Option<&str>,
    protocol: bootfi_model::IrProtocolContext,
    episode_seed: u64,
    exploration_rate_pct: u8,
) -> Option<bootfi_model::StrategyIr> {
    if !crate::ir_executor::should_trigger_exploration(episode_seed, exploration_rate_pct) {
        return None;
    }
    let canon = base_strategy
        .and_then(bootfi_model::strategy_ir_for_legacy_name)
        .unwrap_or("v1:1121100200");
    let base = bootfi_model::StrategyIr::from_canonical_str(canon).ok()?;
    crate::ir_executor::mutate_strategy_ir_for_exploration(
        &base,
        bootfi_model::RuntimeCaps::ANDROID_NON_ROOT,
        protocol,
        episode_seed,
    )
}

/// Converts a completed `AvailabilityDiagReport` into zero-PII `TelemetryEventV2` records
/// with canonical `strategy_ir`, `rst_latency_ratio`, counterfactual `classify_root_cause_v2`,
/// honest `peer_ttl`/`ttl_source`, and optional 5–10% exploration candidate tags.
pub fn report_to_telemetry_v2_events(
    report: &AvailabilityDiagReport,
    episode_id: &str,
    ts_unix_s: u64,
    transport: &str,
    peer_ttl: Option<crate::socket::PeerTtlObservation>,
    exploration_rate_pct: u8,
) -> Vec<bootfi_model::TelemetryEventV2> {
    let ts_bucket_s = bootfi_model::quantize_ts_bucket_s(ts_unix_s);
    let ttl_obs = peer_ttl.unwrap_or_default();
    let run_mode = match report.mode {
        AvailabilityDiagMode::Quick => "quick",
        AvailabilityDiagMode::Full => "full",
        AvailabilityDiagMode::VerifyOnly => "verify_only",
    };

    let mut events = Vec::new();
    let mut seq: u32 = 0;

    for (t_idx, target) in report.targets.iter().enumerate() {
        let direct_failed = !matches!(target.status, ServiceCheckStatus::OkDirect);
        let desync_ok = matches!(target.status, ServiceCheckStatus::OkWithDesync)
            || target.strategies.iter().any(|s| s.ok);
        let is_quic = target.quic_ok == Some(false) && target.tls_ok == Some(true);
        let fail_kind = target.detail.as_deref().and_then(|d| {
            let l = d.to_ascii_lowercase();
            if l.contains("reset") || l.contains("rst") {
                Some("conn_reset")
            } else if l.contains("timeout") {
                Some("timeout")
            } else {
                None
            }
        });
        let rst_ratio =
            bootfi_model::compute_rst_latency_ratio(target.tcp_rtt_ms, target.tls_rtt_ms);
        let diff_outcome = if report.summary.whitelist_active {
            bootfi_model::TelemetryDiffOutcome::DomesticOkForeignBlocked
        } else if matches!(target.status, ServiceCheckStatus::GeoBlocked) {
            bootfi_model::TelemetryDiffOutcome::TlsOkL7Geo403
        } else if matches!(target.status, ServiceCheckStatus::IpTcpBlocked) {
            bootfi_model::TelemetryDiffOutcome::BothTcpTimeout
        } else {
            bootfi_model::TelemetryDiffOutcome::None
        };
        let bytes_recv = target.body_probe_kb.map(|kb| u64::from(kb) * 1024);
        let (root_cause, label_source, label_confidence) = bootfi_model::classify_root_cause_v2(
            target.dns_hijacked,
            direct_failed,
            desync_ok,
            diff_outcome,
            rst_ratio,
            fail_kind,
            bytes_recv,
            is_quic,
        );

        let _episode_seed = ts_bucket_s
            .wrapping_add((t_idx as u64).wrapping_mul(17))
            .wrapping_add(u64::from(target.port));
        let proto_ctx = if target.port == 5222 {
            bootfi_model::IrProtocolContext::BinaryNoise
        } else if target.port == 80 {
            bootfi_model::IrProtocolContext::Http
        } else {
            bootfi_model::IrProtocolContext::Tls
        };
        let _ = (ts_bucket_s, t_idx, proto_ctx, exploration_rate_pct);
        let is_exploration = false;
        let strategy_ir = target
            .best_desync
            .as_deref()
            .and_then(bootfi_model::strategy_ir_for_legacy_name)
            .map(str::to_owned);

        seq = seq.saturating_add(1);
        events.push(bootfi_model::TelemetryEventV2 {
            ts_bucket_s,
            probe_seq: seq,
            episode_id: episode_id.to_owned(),
            run_mode: run_mode.to_owned(),
            is_exploration,
            net: bootfi_model::TelemetryNetContext {
                transport: transport.to_owned(),
                ..bootfi_model::TelemetryNetContext::default()
            },
            target: bootfi_model::TelemetryTargetContext {
                service_class: target.category.clone(),
                protocol: if target.port == 5222 {
                    "wa_noise".to_owned()
                } else if target.port == 80 {
                    "http11".to_owned()
                } else {
                    "tls13".to_owned()
                },
                port_class: match target.port {
                    443 => "https_443".to_owned(),
                    80 => "http_80".to_owned(),
                    5222 => "noise_5222".to_owned(),
                    _ => "other".to_owned(),
                },
                ..bootfi_model::TelemetryTargetContext::default()
            },
            action: bootfi_model::TelemetryActionContext {
                method: if desync_ok {
                    "local_ir".to_owned()
                } else {
                    "direct".to_owned()
                },
                strategy_ir,
                legacy_name: target.best_desync.clone(),
                attempt_idx: 0,
                is_direct_baseline: !desync_ok,
            },
            outcome: bootfi_model::TelemetryOutcome {
                ok: matches!(
                    target.status,
                    ServiceCheckStatus::OkDirect
                        | ServiceCheckStatus::OkWithDesync
                        | ServiceCheckStatus::OkViaSmartDns
                        | ServiceCheckStatus::OkViaProxy
                        | ServiceCheckStatus::OkViaRelay
                ),
                status: format!("{:?}", target.status).to_ascii_lowercase(),
                fail_kind: fail_kind.map(str::to_owned),
                fail_stage: None,
                tls_alert_code: None,
                http_status_class: target.http_status.map(|c| format!("{}xx", c / 100)),
                dns_hijacked: target.dns_hijacked,
            },
            metrics: bootfi_model::TelemetryMetrics {
                dns_ms: target.dns_ms,
                syn_rtt_ms: target.tcp_rtt_ms,
                fail_or_ttfb_ms: target.tls_rtt_ms,
                rst_latency_ratio: rst_ratio,
                bytes_recv,
                peer_ttl: ttl_obs.peer_ttl,
                ttl_source: ttl_obs.ttl_source,
                ..bootfi_model::TelemetryMetrics::default()
            },
            diag: bootfi_model::TelemetryDiag {
                diff_outcome,
                root_cause,
                label_source,
                label_confidence,
                active_layers: Vec::new(),
            },
        });
    }

    events
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::socket::NoopProtector;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn interrupted_auth_or_server_errors_never_trigger_a_route_search() {
        assert!(stop_route_search(ServiceCheckStatus::ServiceUnavailable));
        assert!(stop_route_search(ServiceCheckStatus::CertMitm));
        assert!(stop_route_search(ServiceCheckStatus::WafBlocked));
        assert!(!stop_route_search(ServiceCheckStatus::IpTcpBlocked));
    }

    #[test]
    fn service_response_clears_retry_flags_and_preserves_retry_after() {
        let mut out = DirectStageOutcome {
            report: ServiceTargetReport {
                id: "api".into(),
                category: "youtube".into(),
                label: "YouTube API".into(),
                host: "youtubei.googleapis.com".into(),
                port: 443,
                status: ServiceCheckStatus::DpiTlsBlock,
                resolved_ip: Some("142.250.0.1".into()),
                dns_ms: Some(12),
                dns_hijacked: false,
                tcp_ok: true,
                tcp_rtt_ms: Some(25),
                tls_ok: Some(false),
                tls_rtt_ms: None,
                http_status: None,
                retry_after: None,
                http_dpi_redirect: false,
                body_probe_kb: None,
                quic_ok: None,
                quic_probes: Vec::new(),
                quic_rtt_ms: None,
                best_desync: None,
                strategies: Vec::new(),
                detail: None,
                profile_id: Some("pack_base".into()),
                service_id: Some("youtube".into()),
                root_cause: BlockRootCause::PathDpiTls,
                winning_method: None,
                smart_dns_id: None,
                backup_smart_dns_id: None,
                proxy_node_id: None,
                lock_diagnosis: None,
            },
            resolved_ip: None,
            alt_ips: Vec::new(),
            ws_endpoints: Vec::new(),
            needs_desync: true,
            needs_geo_ip_bypass: true,
            combo_desync: None,
            outer_desync: None,
            edge_ip_override: None,
            used_cf_edge: false,
            port_override: None,
            ws_request_path: None,
            ws_target_hdr: None,
        };
        apply_service_response_to_outcome(
            &mut out,
            BlockRootCause::ServiceRateLimited,
            Some(429),
            Some("120".into()),
            "HTTP 429".into(),
        );
        assert!(!out.needs_desync);
        assert!(!out.needs_geo_ip_bypass);
        assert_eq!(out.report.status, ServiceCheckStatus::ServiceUnavailable);
        assert_eq!(out.report.root_cause, BlockRootCause::ServiceRateLimited);
        assert_eq!(out.report.http_status, Some(429));
        assert_eq!(out.report.retry_after.as_deref(), Some("120"));
        assert_eq!(out.report.tls_ok, Some(true));
        assert_eq!(out.report.detail.as_deref(), Some("HTTP 429"));
    }

    #[test]
    fn cached_winner_prefers_host_then_category_and_scopes_penalties() {
        let mut req = AvailabilityDiagRequest {
            cached_desync_hint: Some(TcpDesyncMode::RawSplit),
            ..Default::default()
        };
        let spec = DynTargetSpec::from(QUICK_TARGETS[0]);
        assert_eq!(
            cached_strategy(&req, &spec),
            Some(DesyncStrategy::RawSplitSni)
        );
        req.compat_profile
            .sni_strategy_map
            .insert(spec.category.clone(), TcpDesyncMode::MssSplit);
        assert_eq!(
            cached_strategy(&req, &spec),
            Some(DesyncStrategy::MssSplitSni)
        );
        req.compat_profile
            .sni_strategy_map
            .insert(spec.host.clone(), TcpDesyncMode::RawMultiSplit);
        req.penalized_strategies
            .insert("unrelated".into(), vec!["raw_multisplit".into()]);
        assert_eq!(
            cached_strategy(&req, &spec),
            Some(DesyncStrategy::RawMultiSplitSni)
        );
        req.penalized_strategies
            .insert(spec.category.clone(), vec!["raw_multisplit".into()]);
        assert_eq!(cached_strategy(&req, &spec), None);
    }

    #[test]
    fn ties_rank_consistently_and_timeout_is_distinct_from_cancellation() {
        for _ in 0..32 {
            let wins = HashMap::from([
                ("host_fake_split", (1, 20)),
                ("split1_disorder_sni", (1, 20)),
            ]);
            assert_eq!(
                rank_winning_strategy(wins, &BTreeMap::new(), "*").map(|(_, s)| s),
                Some("split1_disorder_sni")
            );
        }
        for cancelled in [false, true] {
            let report = failed_diagnostics(
                AvailabilityDiagMode::VerifyOnly,
                Instant::now(),
                &AtomicBool::new(cancelled),
                "diagnostics_timeout",
            );
            assert!(!report.ok);
            assert_eq!(
                report.error.as_deref(),
                Some(if cancelled {
                    "cancelled"
                } else {
                    "diagnostics_timeout"
                })
            );
        }
    }

    #[test]
    fn http80_classifier_flags_external_dpi_redirect() {
        let clean = "HTTP/1.1 301 Moved Permanently\r\nLocation: https://www.youtube.com/\r\n\r\n";
        assert_eq!(
            classify_http80_response(clean, "www.youtube.com"),
            (Some(301), false)
        );

        let dpi = "HTTP/1.1 302 Found\r\nLocation: http://warning.isp.example/block\r\n\r\n";
        assert_eq!(
            classify_http80_response(dpi, "discord.com"),
            (Some(302), true)
        );
    }

    #[tokio::test]
    async fn paths_require_l7_progress_and_respect_trust_failure() {
        let mut ips = vec![
            IpAddr::from([8, 8, 8, 8]),
            IpAddr::from([1, 1, 1, 1]),
            IpAddr::from([9, 9, 9, 9]),
            IpAddr::from([0x2606u16, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111]),
        ];
        prioritize_paths(&mut ips, &[IpAddr::from([1, 0, 0, 1])]);
        assert!(ips[1].is_ipv6());
        assert_eq!(ips[2], IpAddr::from([1, 0, 0, 1]));
        let path = |i: usize, ok: bool, cert: bool| {
            (
                ips[i],
                Some(1),
                DirectTlsL7Result {
                    retry_after: None,
                    direct_tls_ok: !cert,
                    body_ok: ok,
                    cert_mitm: cert,
                    tls_rtt_ms: None,
                    http_status: None,
                    http_dpi_redirect: false,
                    body_probe_kb: None,
                    direct_err: None,
                    l7_root_cause: BlockRootCause::None,
                },
            )
        };
        let won = select_checked_path(async { path(0, false, false) }, async {
            Some(path(1, true, false))
        })
        .await;
        assert_eq!(won.0, ips[1]);
        let failed =
            select_checked_path(async { path(0, false, true) }, async { panic!("no retry") }).await;
        assert!(failed.2.cert_mitm);
        let fast =
            select_checked_path(std::future::pending(), async { Some(path(1, true, false)) }).await;
        assert_eq!(fast.0, ips[1]);
    }

    #[test]
    fn quic_initial_packet_has_valid_rfc9000_long_header() {
        let pkt = build_minimal_quic_initial();
        assert_eq!(pkt.len(), 1200);
        assert_eq!(pkt[0] & 0xf0, 0xc0);
        assert_eq!(&pkt[1..5], &[0x00, 0x00, 0x00, 0x01]);
    }

    #[test]
    fn summary_ranks_raw_split_and_split_above_disorder() {
        let targets = vec![
            ServiceTargetReport {
                id: "yt".to_string(),
                category: "youtube".to_string(),
                label: "YouTube".to_string(),
                host: "www.youtube.com".to_string(),
                port: 443,
                status: ServiceCheckStatus::OkWithDesync,
                resolved_ip: Some("142.251.154.4".to_string()),
                dns_ms: Some(10),
                dns_hijacked: false,
                tcp_ok: true,
                tcp_rtt_ms: Some(20),
                tls_ok: Some(false),
                tls_rtt_ms: None,
                retry_after: None,
                http_status: None,
                http_dpi_redirect: false,
                body_probe_kb: Some(20),
                quic_ok: Some(false),
                quic_rtt_ms: None,
                quic_probes: Vec::new(),
                best_desync: Some("raw_split".to_string()),
                strategies: vec![
                    StrategyProbeResult {
                        strategy: "raw_split".to_string(),
                        ok: true,
                        tls_rtt_ms: Some(90),
                        body_ok: Some(true),
                        error: None,
                    },
                    StrategyProbeResult {
                        strategy: "split".to_string(),
                        ok: true,
                        tls_rtt_ms: Some(90),
                        body_ok: Some(true),
                        error: None,
                    },
                    StrategyProbeResult {
                        strategy: "disorder".to_string(),
                        ok: true,
                        tls_rtt_ms: Some(320),
                        body_ok: Some(true),
                        error: None,
                    },
                ],
                detail: None,
                profile_id: None,
                service_id: None,
                root_cause: BlockRootCause::None,
                winning_method: None,
                smart_dns_id: None,
                backup_smart_dns_id: None,
                proxy_node_id: None,
                lock_diagnosis: None,
            },
            ServiceTargetReport {
                id: "tg_ip".to_string(),
                category: "telegram".to_string(),
                label: "Telegram DC2 IP".to_string(),
                host: "149.154.167.50".to_string(),
                port: 443,
                status: ServiceCheckStatus::IpTcpBlocked,
                resolved_ip: Some("149.154.167.50".to_string()),
                dns_ms: None,
                dns_hijacked: false,
                tcp_ok: false,
                tcp_rtt_ms: None,
                tls_ok: None,
                tls_rtt_ms: None,
                retry_after: None,
                http_status: None,
                http_dpi_redirect: false,
                body_probe_kb: None,
                quic_ok: None,
                quic_rtt_ms: None,
                quic_probes: Vec::new(),
                best_desync: None,
                strategies: Vec::new(),
                detail: None,
                profile_id: None,
                service_id: None,
                root_cause: BlockRootCause::PathIpBlocked,
                winning_method: None,
                smart_dns_id: None,
                backup_smart_dns_id: None,
                proxy_node_id: None,
                lock_diagnosis: None,
            },
        ];

        let summary = build_summary(true, vec!["9.9.9.9 (40 ms)".to_string()], true, &targets);
        assert!(summary.base_internet_ok);
        assert!(summary.quic_blocked);
        assert!(summary.telegram_ip_blocked);
        assert_eq!(
            summary.recommended_desync_mode,
            Some(TcpDesyncMode::RawSplit)
        );
        assert_eq!(
            summary.recommended_strategy_label.as_deref(),
            Some("raw_split")
        );
        assert_eq!(summary.bypass_ok_count, 1);
        assert_eq!(summary.blocked_count, 1);
        assert_eq!(summary.verdict_code, "desync_recommended");
    }

    #[tokio::test]
    async fn loopback_non_tls_and_http80_probes_succeed_offline() -> std::io::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let protector: SharedProtector = Arc::new(NoopProtector);

        let accept_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await?;
            let mut buf = [0u8; 256];
            let _ = sock.read(&mut buf).await?;
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await?;
            Ok::<(), std::io::Error>(())
        });

        let spec = TargetSpec {
            id: "loop",
            category: "reference",
            label: "Loopback",
            host: "127.0.0.1",
            port,
            is_tls: false,
            fixed_ip: Some([127, 0, 0, 1]),
            check_http80: false,
            check_body_probe: false,
            check_quic: false,
            check_ws_upgrade: false,
        };
        let sem = Arc::new(Semaphore::new(4));
        let out = probe_target_direct_stage(
            DynTargetSpec::from(spec),
            AvailabilityDiagMode::Quick,
            true,
            Vec::new(),
            LocalCompatProfile::default(),
            BTreeMap::new(),
            sem,
            protector,
        )
        .await;
        let _ = accept_task.await;
        assert!(out.report.tcp_ok);
        assert_eq!(out.report.status, ServiceCheckStatus::OkDirect);
        assert!(!out.needs_desync);
        Ok(())
    }

    #[test]
    fn http_body_probe_completion_handles_complete_small_responses_and_truncation() {
        let complete_302 = b"HTTP/1.1 302 Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        assert_eq!(
            evaluate_http_body_probe_completion(complete_302, BODY_PROBE_CAP_BYTES, false),
            Some(true)
        );
        assert_eq!(
            evaluate_http_body_probe_completion(complete_302, BODY_PROBE_CAP_BYTES, true),
            Some(true)
        );

        let mut complete_404 = b"HTTP/1.1 404 Not Found\r\nContent-Length: 1097\r\n\r\n".to_vec();
        complete_404.resize(complete_404.len() + 1097, b'x');
        assert_eq!(
            evaluate_http_body_probe_completion(&complete_404, BODY_PROBE_CAP_BYTES, true),
            Some(true)
        );

        let mut truncated_16k = b"HTTP/1.1 200 OK\r\nContent-Length: 50000\r\n\r\n".to_vec();
        truncated_16k.resize(truncated_16k.len() + 16_384, b'y');
        assert_eq!(
            evaluate_http_body_probe_completion(&truncated_16k, BODY_PROBE_CAP_BYTES, false),
            None
        );
        assert_eq!(
            evaluate_http_body_probe_completion(&truncated_16k, BODY_PROBE_CAP_BYTES, true),
            Some(false)
        );

        let mut truncated_chunked =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4000\r\n".to_vec();
        truncated_chunked.resize(truncated_chunked.len() + 16_384, b'z');
        assert_eq!(
            evaluate_http_body_probe_completion(&truncated_chunked, BODY_PROBE_CAP_BYTES, true),
            Some(false)
        );

        let large_ok = vec![b'a'; BODY_PROBE_CAP_BYTES];
        assert_eq!(
            evaluate_http_body_probe_completion(&large_ok, BODY_PROBE_CAP_BYTES, false),
            Some(true)
        );
    }

    #[test]
    fn summary_computes_per_category_recommended_modes() {
        let targets = vec![
            ServiceTargetReport {
                id: "yt".to_string(),
                category: "youtube".to_string(),
                label: "YouTube".to_string(),
                host: "www.youtube.com".to_string(),
                port: 443,
                status: ServiceCheckStatus::OkWithDesync,
                resolved_ip: Some("142.251.154.4".to_string()),
                dns_ms: Some(10),
                dns_hijacked: false,
                tcp_ok: true,
                tcp_rtt_ms: Some(20),
                tls_ok: Some(false),
                tls_rtt_ms: None,
                retry_after: None,
                http_status: None,
                http_dpi_redirect: false,
                body_probe_kb: Some(20),
                quic_ok: Some(false),
                quic_rtt_ms: None,
                quic_probes: Vec::new(),
                best_desync: Some("raw_multisplit".to_string()),
                strategies: vec![StrategyProbeResult {
                    strategy: "raw_multisplit".to_string(),
                    ok: true,
                    tls_rtt_ms: Some(100),
                    body_ok: Some(true),
                    error: None,
                }],
                detail: None,
                profile_id: None,
                service_id: None,
                root_cause: BlockRootCause::None,
                winning_method: None,
                smart_dns_id: None,
                backup_smart_dns_id: None,
                proxy_node_id: None,
                lock_diagnosis: None,
            },
            ServiceTargetReport {
                id: "dc".to_string(),
                category: "discord".to_string(),
                label: "Discord".to_string(),
                host: "discord.com".to_string(),
                port: 443,
                status: ServiceCheckStatus::OkWithDesync,
                resolved_ip: Some("162.159.136.232".to_string()),
                dns_ms: Some(10),
                dns_hijacked: false,
                tcp_ok: true,
                tcp_rtt_ms: Some(20),
                tls_ok: Some(false),
                tls_rtt_ms: None,
                retry_after: None,
                http_status: None,
                http_dpi_redirect: false,
                body_probe_kb: None,
                quic_ok: Some(false),
                quic_rtt_ms: None,
                quic_probes: Vec::new(),
                best_desync: Some("mss_split".to_string()),
                strategies: vec![StrategyProbeResult {
                    strategy: "mss_split".to_string(),
                    ok: true,
                    tls_rtt_ms: Some(85),
                    body_ok: None,
                    error: None,
                }],
                detail: None,
                profile_id: None,
                service_id: None,
                root_cause: BlockRootCause::None,
                winning_method: None,
                smart_dns_id: None,
                backup_smart_dns_id: None,
                proxy_node_id: None,
                lock_diagnosis: None,
            },
        ];

        let summary = build_summary(true, vec!["9.9.9.9 (40 ms)".to_string()], false, &targets);
        assert_eq!(
            summary.recommended_category_modes.get("youtube"),
            Some(&TcpDesyncMode::RawMultiSplit)
        );
        assert_eq!(
            summary.recommended_category_modes.get("discord"),
            Some(&TcpDesyncMode::MssSplit)
        );
    }

    #[test]
    fn quick_and_full_include_wave2_and_ws_dc_ips() {
        let quick = select_strategies_for_mode(AvailabilityDiagMode::Quick, TcpDesyncMode::Auto);
        let full = select_strategies_for_mode(AvailabilityDiagMode::Full, TcpDesyncMode::Auto);
        assert!(quick.contains(&DesyncStrategy::RawOobSni));
        assert!(quick.contains(&DesyncStrategy::RawDisorderSni));
        assert!(full.contains(&DesyncStrategy::HybridMssOob));
        assert!(full.contains(&DesyncStrategy::SniMicroLadder));
        assert!(FULL_EXTRA_TARGETS
            .iter()
            .any(|t| t.id == "telegram_ws4" && t.check_ws_upgrade));

        let ws_target = ServiceTargetReport {
            id: "telegram_ws2".to_string(),
            category: "telegram".to_string(),
            label: "Telegram WS".to_string(),
            host: "zws2.web.telegram.org".to_string(),
            port: 443,
            status: ServiceCheckStatus::OkWithDesync,
            resolved_ip: Some("149.154.167.99".to_string()),
            dns_ms: None,
            dns_hijacked: false,
            tcp_ok: true,
            tcp_rtt_ms: Some(30),
            tls_ok: Some(false),
            tls_rtt_ms: None,
            retry_after: None,
            http_status: None,
            http_dpi_redirect: false,
            body_probe_kb: None,
            quic_ok: None,
            quic_rtt_ms: None,
            quic_probes: Vec::new(),
            best_desync: Some("hybrid_mss_oob".to_string()),
            strategies: vec![StrategyProbeResult {
                strategy: "hybrid_mss_oob".to_string(),
                ok: true,
                tls_rtt_ms: Some(125),
                body_ok: None,
                error: None,
            }],
            detail: None,
            profile_id: None,
            service_id: None,
            root_cause: BlockRootCause::None,
            winning_method: None,
            smart_dns_id: None,
            backup_smart_dns_id: None,
            proxy_node_id: None,
            lock_diagnosis: None,
        };
        let summary = build_summary(true, vec![], false, &[ws_target]);
        assert_eq!(
            summary.recommended_category_modes.get("telegram"),
            Some(&TcpDesyncMode::HybridMssOob)
        );
        assert_eq!(
            summary.recommended_telegram_dc_ips.get(&2),
            Some(&"149.154.167.99".to_string())
        );
    }

    #[tokio::test]
    async fn cancelled_diagnostics_returns_promptly_and_streams_cancelled_stage() {
        let cancel = Arc::new(AtomicBool::new(true));
        let events = Arc::new(parking_lot::Mutex::new(Vec::<DiagProgressEvent>::new()));
        let events_cb = Arc::clone(&events);
        let sink: DiagProgressSink = Arc::new(move |ev| events_cb.lock().push(ev));
        let rep = run_availability_diagnostics_with_progress(
            &AvailabilityDiagRequest::default(),
            Arc::new(NoopProtector),
            Some(sink),
            cancel,
        )
        .await;
        assert!(!rep.ok);
        assert_eq!(rep.error.as_deref(), Some("cancelled"));
        let log = events.lock();
        assert!(log
            .iter()
            .any(|e| e.stage == "cancelled" && e.progress_pct == 100));
    }

    #[test]
    fn interleaved_ws_endpoints_prioritize_tier0_and_span_distinct_ips() {
        let gw220 = IpAddr::V4(TELEGRAM_WS_PRIMARY_GATEWAY_IP);
        let gw99 = IpAddr::V4(Ipv4Addr::new(149, 154, 167, 99));
        let gw41 = IpAddr::V4(Ipv4Addr::new(149, 154, 167, 41));
        let reachable = vec![
            (1, 5, gw41),
            (1, 12, gw99),
            (0, 45, gw220),
            (1, 50, IpAddr::V4(Ipv4Addr::new(149, 154, 175, 205))),
        ];
        let eps = build_interleaved_ws_endpoints(
            reachable,
            "kws2.web.telegram.org",
            "zws2.web.telegram.org",
            "venus.web.telegram.org",
        );
        // First 3 slots MUST be kws2 across 3 distinct gateway IPs, Tier 0 (.220) first!
        assert_eq!(eps[0], (gw220, "kws2.web.telegram.org".to_string()));
        assert_eq!(eps[1], (gw41, "kws2.web.telegram.org".to_string()));
        assert_eq!(eps[2], (gw99, "kws2.web.telegram.org".to_string()));
        assert_eq!(eps[3], (gw220, "zws2.web.telegram.org".to_string()));
    }

    #[test]
    fn all_new_strategies_have_canonical_ranks() {
        for name in [
            "split1_disorder_sni",
            "disorder1_tlsrec_sni",
            "host_fake_split",
            "fake_ttl3_tlsrec_oob",
            "multi_disorder_sni",
            "early_two",
            "early_four",
            "early_name",
            "early_two_paced",
            "early_four_paced",
            "early_name_paced",
            "winclamp_mss_disorder",
        ] {
            assert!(
                canonical_strategy_info(name).is_some(),
                "missing canonical info for {name}"
            );
            assert!(strategy_order_rank(name) < 99, "missing rank for {name}");
        }
    }

    #[test]
    fn summary_excludes_cloudflare_ips_from_telegram_dc_overrides_and_clears_ip_block() {
        let targets = vec![
            ServiceTargetReport {
                id: "telegram_dc2_ip".to_string(),
                category: "telegram".to_string(),
                label: "Telegram DC2 IP".to_string(),
                host: "149.154.167.50".to_string(),
                port: 443,
                status: ServiceCheckStatus::IpTcpBlocked,
                resolved_ip: Some("149.154.167.50".to_string()),
                dns_ms: None,
                dns_hijacked: false,
                tcp_ok: false,
                tcp_rtt_ms: None,
                tls_ok: None,
                tls_rtt_ms: None,
                retry_after: None,
                http_status: None,
                http_dpi_redirect: false,
                body_probe_kb: None,
                quic_ok: None,
                quic_rtt_ms: None,
                quic_probes: Vec::new(),
                best_desync: None,
                strategies: Vec::new(),
                detail: None,
                profile_id: None,
                service_id: None,
                root_cause: BlockRootCause::PathIpBlocked,
                winning_method: None,
                smart_dns_id: None,
                backup_smart_dns_id: None,
                proxy_node_id: None,
                lock_diagnosis: None,
            },
            ServiceTargetReport {
                id: "telegram_ws2".to_string(),
                category: "telegram".to_string(),
                label: "Telegram WS Gateway".to_string(),
                host: "kws2.pclead.co.uk".to_string(),
                port: 80,
                status: ServiceCheckStatus::OkWithDesync,
                resolved_ip: Some("162.159.136.232".to_string()),
                dns_ms: None,
                dns_hijacked: false,
                tcp_ok: true,
                tcp_rtt_ms: Some(295),
                tls_ok: None,
                tls_rtt_ms: Some(295),
                retry_after: None,
                http_status: None,
                http_dpi_redirect: false,
                body_probe_kb: None,
                quic_ok: None,
                quic_rtt_ms: None,
                quic_probes: Vec::new(),
                best_desync: Some("cf_ws80".to_string()),
                strategies: Vec::new(),
                detail: Some("CF Proxy WS/80 101 OK (pclead.co.uk @ 162.159.136.232)".to_string()),
                profile_id: None,
                service_id: None,
                root_cause: BlockRootCause::None,
                winning_method: Some(DomainStrategyMethod::TelegramWs),
                smart_dns_id: None,
                backup_smart_dns_id: None,
                proxy_node_id: None,
                lock_diagnosis: None,
            },
        ];

        let summary = build_summary(true, vec![], false, &targets);
        assert!(!summary.telegram_ip_blocked);
        assert!(summary.recommended_telegram_dc_ips.is_empty());
        assert_eq!(summary.bypass_ok_count, 1);
    }

    #[test]
    fn domain_profiles_build_targets_respects_enabled_order_and_deduplicates_services() {
        use bootfi_model::config::{
            DomainDnsPolicy, DomainProbeSpec, DomainProfileConfig, DomainRouteAction,
            DomainServiceRule,
        };
        let p1 = DomainProfileConfig {
            id: "pack_ai".to_string(),
            name: "ИИ".to_string(),
            description: String::new(),
            enabled: true,
            builtin: true,
            strategy_chain: Vec::new(),
            rules: vec![DomainServiceRule {
                id: "chatgpt".to_string(),
                label: "ChatGPT".to_string(),
                enabled: true,
                domains: vec!["chatgpt.com".to_string(), "api.openai.com".to_string()],
                cidrs: vec![],
                action: DomainRouteAction::Auto,
                dns_policy: DomainDnsPolicy::SmartDns { provider_id: None },
                block_quic_443: false,
                udp_voice_compat: false,
                telegram_ws_bridge: false,
                probes: vec![DomainProbeSpec {
                    host: "chatgpt.com".to_string(),
                    port: 443,
                    http_path: "/".to_string(),
                    ok_http_statuses: vec![200, 302, 403],
                    geo_block_markers: vec![],
                    check_geo_block: true,
                    check_body_20kb: false,
                    check_quic: false,
                    check_ws_upgrade: false,
                    is_tls: true,
                }],
                resolved_binding: None,
                resolved_by_host: Default::default(),
            }],
        };
        let mut p_disabled = p1.clone();
        p_disabled.id = "pack_disabled".to_string();
        p_disabled.enabled = false;

        let targets =
            build_targets_from_domain_profiles(&[p_disabled, p1], AvailabilityDiagMode::Quick);
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].id, "pack_ai_chatgpt");
        assert_eq!(targets[0].host, "chatgpt.com");
        assert_eq!(targets[0].profile_id.as_deref(), Some("pack_ai"));
        assert_eq!(targets[0].service_id.as_deref(), Some("chatgpt"));
        assert_eq!(
            targets[0].l7_spec.as_ref().map(|s| s.http_path.as_str()),
            Some("/")
        );
    }

    #[test]
    fn build_targets_always_injects_telegram_ws2_when_rule_lacks_it() {
        use bootfi_model::config::{
            DomainDnsPolicy, DomainProbeSpec, DomainProfileConfig, DomainRouteAction,
            DomainServiceRule,
        };
        let p = DomainProfileConfig {
            id: "pack_base".to_string(),
            name: "Base Pack".to_string(),
            description: String::new(),
            enabled: true,
            builtin: true,
            strategy_chain: Vec::new(),
            rules: vec![DomainServiceRule {
                id: "telegram".to_string(),
                label: "Telegram".to_string(),
                enabled: true,
                domains: vec!["t.me".to_string(), "web.telegram.org".to_string()],
                cidrs: Vec::new(),
                action: DomainRouteAction::Auto,
                dns_policy: DomainDnsPolicy::CleanDoh,
                block_quic_443: false,
                udp_voice_compat: false,
                telegram_ws_bridge: true,
                probes: vec![
                    DomainProbeSpec {
                        host: "149.154.167.50".to_string(),
                        port: 443,
                        http_path: "/".to_string(),
                        ok_http_statuses: Vec::new(),
                        geo_block_markers: Vec::new(),
                        check_geo_block: false,
                        check_body_20kb: false,
                        check_quic: false,
                        check_ws_upgrade: false,
                        is_tls: false,
                    },
                    DomainProbeSpec {
                        host: "web.telegram.org".to_string(),
                        port: 443,
                        http_path: "/".to_string(),
                        ok_http_statuses: vec![200, 302],
                        geo_block_markers: Vec::new(),
                        check_geo_block: false,
                        check_body_20kb: false,
                        check_quic: false,
                        check_ws_upgrade: false,
                        is_tls: true,
                    },
                ],
                resolved_binding: None,
                resolved_by_host: Default::default(),
            }],
        };

        let quick_targets = build_targets_from_domain_profiles(
            std::slice::from_ref(&p),
            AvailabilityDiagMode::Quick,
        );
        assert!(quick_targets
            .iter()
            .any(|t| t.host == "kws2.web.telegram.org" && t.check_ws_upgrade));

        let full_targets = build_targets_from_domain_profiles(&[p], AvailabilityDiagMode::Full);
        assert!(full_targets
            .iter()
            .any(|t| t.host == "kws2.web.telegram.org" && t.check_ws_upgrade));
        assert!(full_targets
            .iter()
            .any(|t| t.host == "kws4.web.telegram.org" && t.check_ws_upgrade));
    }

    #[test]
    fn summary_collects_proxy_and_relay_strategies_and_ignores_service_outage() {
        let targets = vec![
            ServiceTargetReport {
                id: "chatgpt".to_string(),
                category: "chatgpt".to_string(),
                label: "ChatGPT".to_string(),
                host: "chatgpt.com".to_string(),
                port: 443,
                status: ServiceCheckStatus::OkViaProxy,
                resolved_ip: Some("185.1.1.1".to_string()),
                dns_ms: Some(35),
                dns_hijacked: false,
                tcp_ok: true,
                tcp_rtt_ms: Some(45),
                tls_ok: Some(true),
                tls_rtt_ms: Some(90),
                retry_after: None,
                http_status: Some(200),
                http_dpi_redirect: false,
                body_probe_kb: None,
                quic_ok: None,
                quic_rtt_ms: None,
                quic_probes: Vec::new(),
                best_desync: Some("Proxy EU".to_string()),
                strategies: Vec::new(),
                detail: None,
                profile_id: Some("pack_ai".to_string()),
                service_id: Some("chatgpt".to_string()),
                root_cause: BlockRootCause::ServiceGeoBlocked,
                winning_method: Some(DomainStrategyMethod::UserProxy),
                smart_dns_id: None,
                backup_smart_dns_id: None,
                proxy_node_id: Some("proxy-1".to_string()),
                lock_diagnosis: None,
            },
            ServiceTargetReport {
                id: "claude".to_string(),
                category: "claude".to_string(),
                label: "Claude".to_string(),
                host: "claude.ai".to_string(),
                port: 443,
                status: ServiceCheckStatus::OkViaRelay,
                resolved_ip: None,
                dns_ms: None,
                dns_hijacked: false,
                tcp_ok: true,
                tcp_rtt_ms: Some(110),
                tls_ok: Some(true),
                tls_rtt_ms: Some(110),
                retry_after: None,
                http_status: Some(200),
                http_dpi_redirect: false,
                body_probe_kb: None,
                quic_ok: None,
                quic_rtt_ms: None,
                quic_probes: Vec::new(),
                best_desync: None,
                strategies: Vec::new(),
                detail: None,
                profile_id: Some("pack_ai".to_string()),
                service_id: Some("claude".to_string()),
                root_cause: BlockRootCause::ServiceGeoBlocked,
                winning_method: Some(DomainStrategyMethod::WssRelay),
                smart_dns_id: None,
                backup_smart_dns_id: None,
                proxy_node_id: Some("relay-1".to_string()),
                lock_diagnosis: None,
            },
            ServiceTargetReport {
                id: "gemini".to_string(),
                category: "gemini".to_string(),
                label: "Google AI".to_string(),
                host: "gemini.google.com".to_string(),
                port: 443,
                status: ServiceCheckStatus::ServiceUnavailable,
                resolved_ip: Some("142.250.1.1".to_string()),
                dns_ms: Some(25),
                dns_hijacked: false,
                tcp_ok: true,
                tcp_rtt_ms: Some(30),
                tls_ok: Some(true),
                tls_rtt_ms: Some(60),
                retry_after: None,
                http_status: Some(503),
                http_dpi_redirect: false,
                body_probe_kb: None,
                quic_ok: None,
                quic_rtt_ms: None,
                quic_probes: Vec::new(),
                best_desync: None,
                strategies: Vec::new(),
                detail: Some("Origin HTTP 503 outage".to_string()),
                profile_id: Some("pack_ai".to_string()),
                service_id: Some("gemini".to_string()),
                root_cause: BlockRootCause::ServiceOutage,
                winning_method: None,
                smart_dns_id: None,
                backup_smart_dns_id: None,
                proxy_node_id: None,
                lock_diagnosis: None,
            },
        ];

        let summary = build_summary_with_smart_dns(
            true,
            vec!["1.1.1.1 (20 ms)".to_string()],
            false,
            &targets,
            Vec::new(),
        );
        assert_eq!(summary.bypass_ok_count, 2);
        assert_eq!(summary.blocked_count, 0);
        assert_eq!(summary.resolved_service_strategies.len(), 4);
        assert_eq!(
            summary
                .resolved_service_strategies
                .get("pack_ai:chatgpt@chatgpt.com"),
            summary.resolved_service_strategies.get("pack_ai:chatgpt")
        );
        assert_eq!(
            summary
                .resolved_service_strategies
                .get("pack_ai:claude@claude.ai"),
            summary.resolved_service_strategies.get("pack_ai:claude")
        );
        let chatgpt = summary.resolved_service_strategies.get("pack_ai:chatgpt");
        assert_eq!(
            chatgpt.map(|s| s.method),
            Some(DomainStrategyMethod::UserProxy)
        );
        assert_eq!(
            chatgpt.and_then(|s| s.proxy_node_id.as_deref()),
            Some("proxy-1")
        );
        let claude = summary.resolved_service_strategies.get("pack_ai:claude");
        assert_eq!(
            claude.map(|s| s.method),
            Some(DomainStrategyMethod::WssRelay)
        );
        assert_eq!(
            claude.and_then(|s| s.proxy_node_id.as_deref()),
            Some("relay-1")
        );
    }

    #[test]
    fn summary_upgrades_direct_service_binding_when_sibling_target_needs_desync() {
        let targets = vec![
            ServiceTargetReport {
                id: "pack_base_youtube".to_string(),
                category: "youtube".to_string(),
                label: "YouTube".to_string(),
                host: "www.youtube.com".to_string(),
                port: 443,
                status: ServiceCheckStatus::OkDirect,
                resolved_ip: Some("142.250.74.14".to_string()),
                dns_ms: Some(18),
                dns_hijacked: false,
                tcp_ok: true,
                tcp_rtt_ms: Some(20),
                tls_ok: Some(true),
                tls_rtt_ms: Some(45),
                retry_after: None,
                http_status: Some(200),
                http_dpi_redirect: false,
                body_probe_kb: Some(20),
                quic_ok: Some(false),
                quic_rtt_ms: None,
                quic_probes: Vec::new(),
                best_desync: None,
                strategies: Vec::new(),
                detail: Some("Direct TLS + L7 OK".to_string()),
                profile_id: Some("pack_base".to_string()),
                service_id: Some("youtube".to_string()),
                root_cause: BlockRootCause::None,
                winning_method: Some(DomainStrategyMethod::Direct),
                smart_dns_id: None,
                backup_smart_dns_id: None,
                proxy_node_id: None,
                lock_diagnosis: None,
            },
            ServiceTargetReport {
                id: "pack_base_youtube_2".to_string(),
                category: "youtube".to_string(),
                label: "YouTube (youtubei.googleapis.com)".to_string(),
                host: "youtubei.googleapis.com".to_string(),
                port: 443,
                status: ServiceCheckStatus::OkWithDesync,
                resolved_ip: Some("142.250.74.10".to_string()),
                dns_ms: Some(15),
                dns_hijacked: false,
                tcp_ok: true,
                tcp_rtt_ms: Some(22),
                tls_ok: Some(true),
                tls_rtt_ms: Some(60),
                retry_after: None,
                http_status: Some(204),
                http_dpi_redirect: false,
                body_probe_kb: None,
                quic_ok: None,
                quic_rtt_ms: None,
                quic_probes: Vec::new(),
                best_desync: Some("raw_split".to_string()),
                strategies: vec![StrategyProbeResult {
                    strategy: "raw_split".to_string(),
                    ok: true,
                    tls_rtt_ms: Some(60),
                    body_ok: None,
                    error: None,
                }],
                detail: Some("Bypassed with raw_split".to_string()),
                profile_id: Some("pack_base".to_string()),
                service_id: Some("youtube".to_string()),
                root_cause: BlockRootCause::PathDpiTls,
                winning_method: Some(DomainStrategyMethod::DpiDesync),
                smart_dns_id: None,
                backup_smart_dns_id: None,
                proxy_node_id: None,
                lock_diagnosis: None,
            },
        ];

        let summary = build_summary_with_smart_dns(
            true,
            vec!["9.9.9.9 (18 ms)".to_string()],
            true,
            &targets,
            Vec::new(),
        );
        let yt = summary.resolved_service_strategies.get("pack_base:youtube");
        assert_eq!(yt.map(|s| s.method), Some(DomainStrategyMethod::DpiDesync));
        assert_eq!(
            yt.and_then(|s| s.desync_mode),
            Some(TcpDesyncMode::RawSplit)
        );
    }

    #[test]
    fn summary_preserves_blocked_youtube_sibling_and_promotes_per_host_wave2_mode() {
        let make_target =
            |id: &str,
             host: &str,
             status: ServiceCheckStatus,
             root_cause: BlockRootCause,
             best_desync: Option<&str>,
             strats: Vec<StrategyProbeResult>| ServiceTargetReport {
                id: id.to_string(),
                category: "youtube".to_string(),
                label: host.to_string(),
                host: host.to_string(),
                port: 443,
                status,
                resolved_ip: Some("142.250.74.14".to_string()),
                dns_ms: Some(15),
                dns_hijacked: false,
                tcp_ok: true,
                tcp_rtt_ms: Some(20),
                tls_ok: Some(matches!(
                    status,
                    ServiceCheckStatus::OkDirect | ServiceCheckStatus::OkWithDesync
                )),
                tls_rtt_ms: matches!(
                    status,
                    ServiceCheckStatus::OkDirect | ServiceCheckStatus::OkWithDesync
                )
                .then_some(55),
                retry_after: None,
                http_status: None,
                http_dpi_redirect: false,
                body_probe_kb: None,
                quic_ok: None,
                quic_rtt_ms: None,
                quic_probes: Vec::new(),
                best_desync: best_desync.map(str::to_string),
                strategies: strats,
                detail: None,
                profile_id: Some("pack_base".to_string()),
                service_id: Some("youtube".to_string()),
                root_cause,
                winning_method: None,
                smart_dns_id: None,
                backup_smart_dns_id: None,
                proxy_node_id: None,
                lock_diagnosis: None,
            };

        // Case 1: www.youtube.com OK_DIRECT, youtubei.googleapis.com DpiTlsBlock, i.ytimg.com OK_DIRECT
        let blocked_targets = vec![
            make_target(
                "pack_base_youtube",
                "www.youtube.com",
                ServiceCheckStatus::OkDirect,
                BlockRootCause::None,
                None,
                Vec::new(),
            ),
            make_target(
                "pack_base_youtube_2",
                "youtubei.googleapis.com",
                ServiceCheckStatus::DpiTlsBlock,
                BlockRootCause::PathDpiTls,
                None,
                Vec::new(),
            ),
            make_target(
                "pack_base_youtube_3",
                "i.ytimg.com",
                ServiceCheckStatus::OkDirect,
                BlockRootCause::None,
                None,
                Vec::new(),
            ),
        ];
        let s1 = build_summary_with_smart_dns(true, Vec::new(), true, &blocked_targets, Vec::new());
        let yt1 = s1.resolved_service_strategies.get("pack_base:youtube");
        assert_eq!(yt1.map(|r| r.root_cause), Some(BlockRootCause::PathDpiTls));

        // Case 2: www.youtube.com wins with raw_split while youtubei requires fake_ttl_tlsrec
        let split_targets = vec![
            make_target(
                "pack_base_youtube",
                "www.youtube.com",
                ServiceCheckStatus::OkWithDesync,
                BlockRootCause::PathDpiTls,
                Some("raw_split"),
                vec![StrategyProbeResult {
                    strategy: "raw_split".to_string(),
                    ok: true,
                    tls_rtt_ms: Some(40),
                    body_ok: None,
                    error: None,
                }],
            ),
            make_target(
                "pack_base_youtube_2",
                "youtubei.googleapis.com",
                ServiceCheckStatus::OkWithDesync,
                BlockRootCause::PathDpiTls,
                Some("fake_ttl_tlsrec"),
                vec![
                    StrategyProbeResult {
                        strategy: "raw_split".to_string(),
                        ok: false,
                        tls_rtt_ms: None,
                        body_ok: None,
                        error: Some("reset".to_string()),
                    },
                    StrategyProbeResult {
                        strategy: "fake_ttl_tlsrec".to_string(),
                        ok: true,
                        tls_rtt_ms: Some(60),
                        body_ok: None,
                        error: None,
                    },
                ],
            ),
        ];
        let s2 = build_summary_with_smart_dns(true, Vec::new(), true, &split_targets, Vec::new());
        assert_eq!(
            s2.recommended_category_modes.get("youtubei.googleapis.com"),
            Some(&TcpDesyncMode::FakeTtlTlsRec)
        );

        // Several successful endpoints for the same strategy on one target are one vote.
        let mut repeated = split_targets.clone();
        let duplicate = repeated[1].strategies[1].clone();
        repeated[1].strategies.push(duplicate);
        let dedup = build_summary(true, Vec::new(), false, &repeated);
        assert_eq!(
            dedup.recommended_category_modes,
            s2.recommended_category_modes
        );
        assert_eq!(dedup.recommended_desync_mode, s2.recommended_desync_mode);

        let endpoints = HashMap::from([
            (
                "raw_split".into(),
                (IpAddr::V4(Ipv4Addr::LOCALHOST), "first.example".into()),
            ),
            (
                "fake_ttl_tlsrec".into(),
                (
                    IpAddr::V4(Ipv4Addr::new(192, 0, 2, 4)),
                    "best.example".into(),
                ),
            ),
        ]);
        apply_winning_measurement(&mut repeated[1], "fake_ttl_tlsrec", endpoints);
        assert_eq!(repeated[1].host, "best.example");
        assert_eq!(repeated[1].resolved_ip.as_deref(), Some("192.0.2.4"));
        assert_eq!(repeated[1].tls_rtt_ms, Some(60));

        // A category-specific penalty cannot become the global default through that category.
        let penalties = BTreeMap::from([("youtube".to_owned(), vec!["raw_split".to_owned()])]);
        let ranked = build_summary_with_smart_dns_and_penalties(
            true,
            Vec::new(),
            false,
            &split_targets,
            Vec::new(),
            &penalties,
        );
        assert_eq!(
            ranked.recommended_desync_mode,
            Some(TcpDesyncMode::FakeTtlTlsRec)
        );

        let offline_hint_but_passing = vec![make_target(
            "pack_base_whatsapp",
            "web.whatsapp.com",
            ServiceCheckStatus::OkWithDesync,
            BlockRootCause::PathDpiTls,
            Some("raw_oob"),
            vec![StrategyProbeResult {
                strategy: "raw_oob".to_string(),
                ok: true,
                tls_rtt_ms: Some(120),
                body_ok: None,
                error: None,
            }],
        )];
        let s3 = build_summary_with_smart_dns(
            false,
            Vec::new(),
            false,
            &offline_hint_but_passing,
            Vec::new(),
        );
        assert!(s3.base_internet_ok);
        assert_ne!(s3.verdict_code, "network_offline");
    }

    #[test]
    fn penalty_and_oob_ranking_avoid_failing_oob_without_sacrificing_sole_oob_winner() {
        let mut penalized = BTreeMap::new();
        penalized.insert("whatsapp".to_string(), vec!["raw_oob".to_string()]);

        let passing_both = vec![
            StrategyProbeResult {
                strategy: "raw_oob".to_string(),
                ok: true,
                tls_rtt_ms: Some(150),
                body_ok: Some(true),
                error: None,
            },
            StrategyProbeResult {
                strategy: "split1_disorder_sni".to_string(),
                ok: true,
                tls_rtt_ms: Some(190),
                body_ok: Some(true),
                error: None,
            },
        ];

        // 1. Even WITHOUT penalty, clean split1_disorder_sni within 120ms beats raw_oob (+120ms bias)
        assert_eq!(
            pick_best_from_results(&passing_both).as_deref(),
            Some("split1_disorder_sni")
        );

        // 2. When raw_oob is explicitly penalized for whatsapp, split1_disorder_sni wins even if slower
        let oob_much_faster = vec![
            StrategyProbeResult {
                strategy: "raw_oob".to_string(),
                ok: true,
                tls_rtt_ms: Some(90),
                body_ok: Some(true),
                error: None,
            },
            StrategyProbeResult {
                strategy: "split1_disorder_sni".to_string(),
                ok: true,
                tls_rtt_ms: Some(450),
                body_ok: Some(true),
                error: None,
            },
        ];
        assert_eq!(
            pick_best_from_results_with_penalty(&oob_much_faster, &penalized, "whatsapp")
                .as_deref(),
            Some("split1_disorder_sni")
        );

        // 3. When raw_oob is the ONLY passing strategy, it still wins as fallback
        let only_oob = vec![StrategyProbeResult {
            strategy: "raw_oob".to_string(),
            ok: true,
            tls_rtt_ms: Some(180),
            body_ok: Some(true),
            error: None,
        }];
        assert_eq!(
            pick_best_from_results_with_penalty(&only_oob, &penalized, "whatsapp").as_deref(),
            Some("raw_oob")
        );

        // 4. Global summary ranking respects penalized strategies too
        let mut wins = HashMap::new();
        wins.insert("raw_oob", (2, 200));
        wins.insert("raw_split", (2, 300));
        assert_eq!(
            rank_winning_strategy(wins, &penalized, "whatsapp").map(|(_, c)| c),
            Some("raw_split")
        );
    }

    #[test]
    fn stage1_base_http_head_rejects_captive_portal_redirects() {
        let valid_204 = "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n";
        assert!(validate_base_http_head(
            valid_204,
            "cp.cloudflare.com",
            &[200, 204]
        ));

        let same_site_ya = "HTTP/1.1 302 Found\r\nLocation: https://yandex.ru/\r\n\r\n";
        assert!(validate_base_http_head(
            same_site_ya,
            "ya.ru",
            &[200, 204, 301, 302, 303, 307, 308]
        ));

        let captive_portal =
            "HTTP/1.1 302 Found\r\nLocation: http://login.wifi-portal.local/auth\r\n\r\n";
        assert!(!validate_base_http_head(
            captive_portal,
            "ya.ru",
            &[200, 204, 301, 302, 303, 307, 308]
        ));
    }

    #[test]
    fn three_layer_lock_picker_summary_preserves_all_layers_and_whitelist_verdict() {
        let mut target = ServiceTargetReport {
            id: "chatgpt_api".to_string(),
            category: "chatgpt".to_string(),
            label: "ChatGPT".to_string(),
            host: "api.openai.com".to_string(),
            port: 2053,
            status: ServiceCheckStatus::OkViaRelay,
            resolved_ip: Some("172.67.0.1".to_string()),
            dns_ms: Some(25),
            dns_hijacked: false,
            tcp_ok: true,
            tcp_rtt_ms: Some(40),
            tls_ok: Some(true),
            tls_rtt_ms: Some(180),
            retry_after: None,
            http_status: Some(401),
            http_dpi_redirect: false,
            body_probe_kb: Some(1),
            quic_ok: None,
            quic_probes: Vec::new(),
            quic_rtt_ms: None,
            best_desync: Some("CF Relay".to_string()),
            strategies: Vec::new(),
            detail: None,
            profile_id: Some("pack_ai".to_string()),
            service_id: Some("chatgpt".to_string()),
            root_cause: BlockRootCause::BothPathAndService,
            winning_method: Some(DomainStrategyMethod::WssRelay),
            smart_dns_id: None,
            backup_smart_dns_id: None,
            proxy_node_id: Some("relay-1".to_string()),
            lock_diagnosis: Some(LockLayerState {
                whitelist_blocked: true,
                whitelist_bypass: Some("cf_clean_edge:172.67.0.1:2053".to_string()),
                tspu_blocked: true,
                tspu_kind: Some("tls_sni".to_string()),
                tspu_bypass: Some("early_name_hold".to_string()),
                target_site_blocked: true,
                target_site_kind: Some("geo_block".to_string()),
                target_site_bypass: Some("wss_relay:relay-1".to_string()),
                unlocked: true,
            }),
        };
        target.detail = target
            .lock_diagnosis
            .as_ref()
            .map(|l| format_lock_stack_detail(l, "CF Relay", 180));

        let summary = build_summary_with_context(
            true,
            true,
            Vec::new(),
            false,
            &[target],
            Vec::new(),
            &BTreeMap::new(),
        );
        assert!(summary.whitelist_active);
        assert_eq!(summary.layered_unlock_count, 1);
        let Some(binding) = summary.resolved_service_strategies.get("pack_ai:chatgpt") else {
            panic!("binding present");
        };
        assert_eq!(binding.method, DomainStrategyMethod::WssRelay);
        assert_eq!(
            binding.outer_desync_mode,
            Some(TcpDesyncMode::EarlyNameHold)
        );
        assert_eq!(binding.edge_ip_override.as_deref(), Some("172.67.0.1"));
        assert_eq!(binding.edge_port_override, Some(2053));
        assert_eq!(
            binding.active_layers,
            vec![
                bootfi_model::LockLayer::Whitelist,
                bootfi_model::LockLayer::Tspu,
                bootfi_model::LockLayer::TargetSite,
            ]
        );

        let blocked_wl = ServiceTargetReport {
            id: "yt".to_string(),
            category: "youtube".to_string(),
            label: "YouTube".to_string(),
            host: "www.youtube.com".to_string(),
            port: 443,
            status: ServiceCheckStatus::IpTcpBlocked,
            resolved_ip: None,
            dns_ms: None,
            dns_hijacked: false,
            tcp_ok: false,
            tcp_rtt_ms: None,
            tls_ok: Some(false),
            tls_rtt_ms: None,
            retry_after: None,
            http_status: None,
            http_dpi_redirect: false,
            body_probe_kb: None,
            quic_ok: None,
            quic_probes: Vec::new(),
            quic_rtt_ms: None,
            best_desync: None,
            strategies: Vec::new(),
            detail: None,
            profile_id: Some("pack_base".to_string()),
            service_id: Some("youtube".to_string()),
            root_cause: BlockRootCause::PathIpBlocked,
            winning_method: None,
            smart_dns_id: None,
            backup_smart_dns_id: None,
            proxy_node_id: None,
            lock_diagnosis: None,
        };
        let wl_summary = build_summary_with_context(
            true,
            true,
            Vec::new(),
            false,
            &[blocked_wl],
            Vec::new(),
            &BTreeMap::new(),
        );
        assert!(wl_summary.whitelist_active);
        assert_eq!(wl_summary.verdict_code, "whitelist_restricted");
        assert_eq!(wl_summary.layered_unlock_count, 0);
    }

    #[test]
    fn parse_edge_override_rejects_private_addresses() {
        assert_eq!(
            parse_edge_override_from_bypass(Some("cf_clean_edge:172.67.0.1:2053")),
            (Some("172.67.0.1".to_string()), Some(2053))
        );
        assert_eq!(
            parse_edge_override_from_bypass(Some("edge:192.168.1.5:443")),
            (None, None)
        );
        assert_eq!(
            parse_edge_override_from_bypass(Some("cf_clean_edge:127.0.0.1:443")),
            (None, None)
        );
    }

    #[test]
    fn order_wave2_prioritizes_unfailed_strategy_families() {
        let wave1_results = vec![
            StrategyProbeResult {
                strategy: "raw_oob".to_string(),
                ok: false,
                body_ok: Some(false),
                tls_rtt_ms: None,
                error: Some("reset".to_string()),
            },
            StrategyProbeResult {
                strategy: "split1_oob_sni".to_string(),
                ok: false,
                body_ok: Some(false),
                tls_rtt_ms: None,
                error: Some("reset".to_string()),
            },
        ];
        let mut penalized = BTreeMap::new();
        penalized.insert("youtube".to_string(), vec!["early_two_hold".to_string()]);
        let ordered =
            order_wave2_by_family_health(&WAVE2_STRATEGIES, &wave1_results, &penalized, "youtube");
        let micro_pos = ordered
            .iter()
            .position(|&s| s == DesyncStrategy::TlsRecMicro8)
            .unwrap_or(usize::MAX);
        let oob_pos = ordered
            .iter()
            .position(|&s| s == DesyncStrategy::EarlyTwoOob)
            .unwrap_or(usize::MAX);
        let pen_pos = ordered
            .iter()
            .position(|&s| s == DesyncStrategy::EarlyTwoHold)
            .unwrap_or(0);
        assert!(
            micro_pos < oob_pos,
            "expected MicroRecord before failed Oob"
        );
        assert!(oob_pos < pen_pos, "expected penalized strategy last");
    }

    #[test]
    fn regression_focused_domain_targets_skip_ws_injection_and_web_tg_does_not_mark_passing() {
        use bootfi_model::{DomainDnsPolicy, DomainProbeSpec, DomainServiceRule};
        let make_rep =
            |id: &str, host: &str, status: ServiceCheckStatus, strats: Vec<StrategyProbeResult>| {
                ServiceTargetReport {
                    id: id.to_string(),
                    category: "telegram".to_string(),
                    label: id.to_string(),
                    host: host.to_string(),
                    port: 443,
                    status,
                    resolved_ip: Some("149.154.167.50".to_string()),
                    dns_ms: Some(10),
                    dns_hijacked: false,
                    tcp_ok: true,
                    tcp_rtt_ms: Some(20),
                    tls_ok: Some(matches!(
                        status,
                        ServiceCheckStatus::OkDirect | ServiceCheckStatus::OkWithDesync
                    )),
                    tls_rtt_ms: matches!(
                        status,
                        ServiceCheckStatus::OkDirect | ServiceCheckStatus::OkWithDesync
                    )
                    .then_some(45),
                    retry_after: None,
                    http_status: None,
                    http_dpi_redirect: false,
                    body_probe_kb: None,
                    quic_ok: None,
                    quic_rtt_ms: None,
                    quic_probes: Vec::new(),
                    best_desync: strats.first().map(|s| s.strategy.clone()),
                    strategies: strats,
                    detail: None,
                    profile_id: Some("pack_base".to_string()),
                    service_id: Some("telegram".to_string()),
                    root_cause: BlockRootCause::None,
                    winning_method: None,
                    smart_dns_id: None,
                    backup_smart_dns_id: None,
                    proxy_node_id: None,
                    lock_diagnosis: None,
                }
            };
        let profiles = vec![DomainProfileConfig {
            id: "pack_base".to_string(),
            name: "Base".to_string(),
            description: String::new(),
            enabled: true,
            builtin: true,
            strategy_chain: vec![
                DomainStrategyMethod::Direct,
                DomainStrategyMethod::DpiDesync,
            ],
            rules: vec![DomainServiceRule {
                id: "telegram".to_string(),
                label: "Telegram".to_string(),
                enabled: true,
                domains: vec!["web.telegram.org".to_string()],
                cidrs: vec![],
                action: DomainRouteAction::Auto,
                dns_policy: DomainDnsPolicy::CleanDoh,
                block_quic_443: false,
                udp_voice_compat: false,
                telegram_ws_bridge: true,
                probes: vec![DomainProbeSpec {
                    host: "web.telegram.org".to_string(),
                    port: 443,
                    is_tls: true,
                    http_path: "/".to_string(),
                    ok_http_statuses: vec![200],
                    check_body_20kb: false,
                    check_ws_upgrade: false,
                    check_geo_block: false,
                    geo_block_markers: vec![],
                    check_quic: false,
                }],
                resolved_binding: None,
                resolved_by_host: Default::default(),
            }],
        }];
        let targets =
            build_targets_from_domain_profiles_scoped(&profiles, AvailabilityDiagMode::Full, true);
        assert!(
            targets
                .iter()
                .all(|t| !t.host.starts_with("kws2.") && !t.host.starts_with("kws4.")),
            "focused run must not inject kws2/kws4 probes"
        );

        let web_ok = make_rep(
            "pack_base_telegram",
            "web.telegram.org",
            ServiceCheckStatus::OkDirect,
            vec![],
        );
        let mut ip_blocked = make_rep(
            "pack_base_telegram_ip",
            "149.154.167.50",
            ServiceCheckStatus::IpTcpBlocked,
            vec![],
        );
        ip_blocked.root_cause = BlockRootCause::PathIpBlocked;
        let summary = build_summary(true, Vec::new(), false, &[web_ok, ip_blocked]);
        let tg_binding = summary
            .resolved_service_strategies
            .get("pack_base:telegram");
        assert_eq!(
            tg_binding.map(|b| b.root_cause),
            Some(BlockRootCause::PathIpBlocked),
            "web.telegram.org alone must not mask blocked telegram DC IP as passing"
        );
        assert!(summary
            .resolved_service_strategies
            .contains_key("pack_base:telegram@web.telegram.org"));
    }

    #[test]
    fn regression_verdict_code_prefers_desync_recommended_when_bypass_ok() {
        let ok = ServiceTargetReport {
            id: "pack_base_youtube".to_string(),
            category: "youtube".to_string(),
            label: "YouTube".to_string(),
            host: "www.youtube.com".to_string(),
            port: 443,
            status: ServiceCheckStatus::OkWithDesync,
            resolved_ip: Some("142.250.0.1".to_string()),
            dns_ms: Some(10),
            dns_hijacked: false,
            tcp_ok: true,
            tcp_rtt_ms: Some(20),
            tls_ok: Some(true),
            tls_rtt_ms: Some(45),
            retry_after: None,
            http_status: Some(200),
            http_dpi_redirect: false,
            body_probe_kb: None,
            quic_ok: None,
            quic_rtt_ms: None,
            quic_probes: Vec::new(),
            best_desync: Some("raw_split".to_string()),
            strategies: vec![StrategyProbeResult {
                strategy: "raw_split".to_string(),
                ok: true,
                tls_rtt_ms: Some(45),
                body_ok: None,
                error: None,
            }],
            detail: None,
            profile_id: Some("pack_base".to_string()),
            service_id: Some("youtube".to_string()),
            root_cause: BlockRootCause::PathDpiTls,
            winning_method: None,
            smart_dns_id: None,
            backup_smart_dns_id: None,
            proxy_node_id: None,
            lock_diagnosis: None,
        };
        let summary = build_summary(true, Vec::new(), false, &[ok]);
        assert_eq!(summary.bypass_ok_count, 1);
        assert_eq!(summary.verdict_code, "desync_recommended");
    }

    #[test]
    fn iter2_tls_record_split_disabled_filters_all_tlsrec_strategies_in_wave_and_cache() {
        let spec = DynTargetSpec {
            id: "yt".to_string(),
            category: "youtube".to_string(),
            label: "YT".to_string(),
            host: "www.youtube.com".to_string(),
            port: 443,
            is_tls: true,
            fixed_ip: None,
            check_http80: false,
            check_body_probe: false,
            check_ws_upgrade: false,
            l7_spec: None,
            check_quic: false,
            profile_id: None,
            service_id: None,
            strategy_chain: Vec::new(),
        };
        let mut req = AvailabilityDiagRequest {
            mode: AvailabilityDiagMode::Full,
            compat_profile: LocalCompatProfile {
                tls_record_split: false,
                ..LocalCompatProfile::default()
            },
            ..AvailabilityDiagRequest::default()
        };
        for mode in [
            TcpDesyncMode::WinClampMssDisorder,
            TcpDesyncMode::TlsRecMicro16,
            TcpDesyncMode::Disorder1TlsRecSni,
        ] {
            req.cached_desync_hint = Some(mode);
            assert_eq!(cached_strategy(&req, &spec), None);
        }
        req.cached_desync_hint = Some(TcpDesyncMode::RawSplit);
        assert_eq!(
            cached_strategy(&req, &spec),
            Some(DesyncStrategy::RawSplitSni)
        );

        let rt = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(r) => r,
            Err(e) => panic!("runtime init failed: {e}"),
        };
        let wres = rt.block_on(run_target_strategy_wave(
            spec,
            Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))),
            Vec::new(),
            Some(1),
            None,
            None,
            &[
                DesyncStrategy::WinClampMssDisorder,
                DesyncStrategy::TlsRecMicro16,
                DesyncStrategy::Disorder1TlsRecSni,
            ],
            1,
            Duration::from_millis(500),
            Duration::from_millis(300),
            req.compat_profile.clone(),
            Arc::new(Semaphore::new(2)),
            Arc::new(crate::NoopProtector),
            Arc::new(AtomicBool::new(false)),
        ));
        assert!(wres.results.is_empty());
    }

    #[test]
    fn iter2_role_penalty_demotes_category_default_without_cross_penalizing_sibling_role() {
        let mut penalized = BTreeMap::new();
        penalized.insert("youtube.video".to_string(), vec!["raw_oob".to_string()]);
        assert!(is_strategy_penalized(
            &penalized,
            "youtube.video",
            "raw_oob"
        ));
        assert!(is_strategy_penalized(&penalized, "youtube", "raw_oob"));
        assert!(!is_strategy_penalized(&penalized, "youtube.api", "raw_oob"));

        let target = ServiceTargetReport {
            id: "yt_video".to_string(),
            category: "youtube".to_string(),
            label: "YT Video".to_string(),
            host: "rr1.googlevideo.com".to_string(),
            port: 443,
            status: ServiceCheckStatus::OkWithDesync,
            resolved_ip: Some("142.250.74.14".to_string()),
            dns_ms: Some(5),
            dns_hijacked: false,
            tcp_ok: true,
            tcp_rtt_ms: Some(20),
            tls_ok: Some(true),
            tls_rtt_ms: Some(40),
            retry_after: None,
            http_status: Some(200),
            http_dpi_redirect: false,
            body_probe_kb: None,
            quic_ok: None,
            quic_rtt_ms: None,
            quic_probes: Vec::new(),
            best_desync: Some("raw_oob".to_string()),
            strategies: vec![
                StrategyProbeResult {
                    strategy: "raw_oob".to_string(),
                    ok: true,
                    tls_rtt_ms: Some(40),
                    body_ok: None,
                    error: None,
                },
                StrategyProbeResult {
                    strategy: "raw_split".to_string(),
                    ok: true,
                    tls_rtt_ms: Some(60),
                    body_ok: None,
                    error: None,
                },
            ],
            detail: None,
            profile_id: Some("base_pack".to_string()),
            service_id: Some("youtube".to_string()),
            root_cause: BlockRootCause::PathDpiTls,
            winning_method: Some(DomainStrategyMethod::DpiDesync),
            smart_dns_id: None,
            backup_smart_dns_id: None,
            proxy_node_id: None,
            lock_diagnosis: None,
        };
        let summary = build_summary_with_smart_dns_and_penalties(
            true,
            Vec::new(),
            false,
            &[target],
            Vec::new(),
            &penalized,
        );
        assert_eq!(
            summary.recommended_category_modes.get("youtube").copied(),
            Some(TcpDesyncMode::RawSplit)
        );
    }

    #[test]
    fn iter2_summary_preserves_host_binding_for_alt_https_port() {
        let target = ServiceTargetReport {
            id: "discord_api".to_string(),
            category: "discord".to_string(),
            label: "Discord".to_string(),
            host: "discord.com".to_string(),
            port: 8443,
            status: ServiceCheckStatus::OkDirect,
            resolved_ip: Some("162.159.135.42".to_string()),
            dns_ms: Some(5),
            dns_hijacked: false,
            tcp_ok: true,
            tcp_rtt_ms: Some(25),
            tls_ok: Some(true),
            tls_rtt_ms: Some(55),
            retry_after: None,
            http_status: Some(200),
            http_dpi_redirect: false,
            body_probe_kb: None,
            quic_ok: None,
            quic_rtt_ms: None,
            quic_probes: Vec::new(),
            best_desync: None,
            strategies: Vec::new(),
            detail: None,
            profile_id: Some("base_pack".to_string()),
            service_id: Some("discord".to_string()),
            root_cause: BlockRootCause::None,
            winning_method: Some(DomainStrategyMethod::Direct),
            smart_dns_id: None,
            backup_smart_dns_id: None,
            proxy_node_id: None,
            lock_diagnosis: Some(LockLayerState {
                whitelist_blocked: true,
                whitelist_bypass: Some("cf_clean_edge:162.159.135.42:8443".to_string()),
                unlocked: true,
                ..LockLayerState::default()
            }),
        };
        let summary = build_summary(true, Vec::new(), false, &[target]);
        let binding = summary
            .resolved_service_strategies
            .get("base_pack:discord@discord.com");
        assert!(binding.is_some());
        assert_eq!(binding.and_then(|b| b.edge_port_override), Some(8443));
    }
}
