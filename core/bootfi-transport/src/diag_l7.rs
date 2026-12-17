use crate::diagnostics::{evaluate_http_body_probe_completion, probe_tls_body_20kb};
use crate::dns::{
    build_dns_query, extract_dns_answers, resolve_dns_doh, resolve_dns_via_smart_provider,
};
use crate::error::TransportError;
use crate::local_compat::{
    strategy_name, strategy_tcp_mss, strategy_tcp_window_clamp, strategy_to_desync_mode,
    DesyncFirstWriteStream, DesyncStrategy,
};
use crate::proxy::{http_connect, https_connect, socks5_connect, ProxyAuth, ProxyTarget};
use crate::socket::{connect_tcp_protected_with_opts, SharedProtector, SocketProtector};
use crate::tls::{connect_tls_stream, TlsClientProfile};
use crate::wss_relay::connect_wss_tcp_relay;
use bootfi_model::{
    is_private_or_lan_ip, BlockRootCause, DomainProbeSpec, LocalCompatProfile, NodeConfig,
    NodeKind, SecretBundle, SmartDnsProvider, TcpDesyncMode,
};
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinSet;

const L7_PROBE_CAP_BYTES: usize = 20_480;

const DEFAULT_GEO_MARKERS: &[&str] = &[
    "unsupported_country",
    "unsupported_country_region_territory",
    "not available in your country",
    "isn't available yet in your country",
    "user location is not supported",
    "location is not supported",
    "unavailable in your region",
    "not available in your region",
    "region is not supported",
    "blocked in your country",
    "service is not available in your area",
];

#[derive(Debug, Clone)]
pub struct L7ProbeSpec {
    pub http_path: String,
    pub ok_http_statuses: Vec<u16>,
    pub geo_block_markers: Vec<String>,
    pub check_geo_block: bool,
    pub check_body_20kb: bool,
}

impl From<&DomainProbeSpec> for L7ProbeSpec {
    fn from(spec: &DomainProbeSpec) -> Self {
        Self {
            http_path: if spec.http_path.trim().is_empty() {
                "/".to_string()
            } else {
                spec.http_path.clone()
            },
            ok_http_statuses: spec.ok_http_statuses.clone(),
            geo_block_markers: spec.geo_block_markers.clone(),
            check_geo_block: spec.check_geo_block,
            check_body_20kb: spec.check_body_20kb,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct L7ProbeOutcome {
    pub ok: bool,
    pub http_status: Option<u16>,
    pub body_kb: u32,
    pub stalled_16k: bool,
    pub http_dpi_redirect: bool,
    pub root_cause: BlockRootCause,
    pub detail: String,
}

/// Classifies an HTTP/HTTPS L7 response into exact root causes (Direct OK, Geo-block, WAF, 16KB DPI stall, DPI redirect).
pub fn classify_l7_http_response(
    raw: &[u8],
    expected_host: &str,
    spec: &L7ProbeSpec,
    eof_or_close: bool,
) -> L7ProbeOutcome {
    let body_kb = ((raw.len() + 512) / 1024) as u32;
    let Some(hdr_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return L7ProbeOutcome {
            ok: false,
            http_status: None,
            body_kb,
            stalled_16k: eof_or_close && !raw.is_empty(),
            http_dpi_redirect: false,
            root_cause: if spec.check_body_20kb {
                BlockRootCause::PathDpi16kThrottle
            } else {
                BlockRootCause::PathDpiTls
            },
            detail: "Truncated or missing HTTP response headers".to_string(),
        };
    };

    let head = String::from_utf8_lossy(&raw[..hdr_end]);
    let head_lower = head.to_ascii_lowercase();
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok());

    let mut location_lower: Option<String> = None;
    let mut cf_mitigated = false;
    for line in head_lower.lines() {
        if let Some(loc) = line.strip_prefix("location:") {
            location_lower = Some(loc.trim().to_string());
        } else if let Some(val) = line.strip_prefix("cf-mitigated:") {
            if val.contains("challenge") {
                cf_mitigated = true;
            }
        }
    }

    let body_str_lower = String::from_utf8_lossy(&raw[hdr_end + 4..]).to_ascii_lowercase();

    // 1. Check WAF / Cloudflare Challenge first
    if cf_mitigated
        || (matches!(status, Some(403 | 503))
            && (body_str_lower.contains("just a moment")
                || body_str_lower.contains("attention required")
                || body_str_lower.contains("cf-challenge")))
    {
        return L7ProbeOutcome {
            ok: false,
            http_status: status,
            body_kb,
            stalled_16k: false,
            http_dpi_redirect: false,
            root_cause: BlockRootCause::ServiceWafChallenge,
            detail: format!("WAF/Cloudflare challenge (HTTP {})", status.unwrap_or(403)),
        };
    }

    // 2. Check remote server-side 5xx outage (distinguishable from DPI block and device offline)
    if status.is_some_and(|s| (500..=599).contains(&s)) {
        return L7ProbeOutcome {
            ok: false,
            http_status: status,
            body_kb,
            stalled_16k: false,
            http_dpi_redirect: false,
            root_cause: BlockRootCause::ServiceOutage,
            detail: format!("Remote service error (HTTP {})", status.unwrap_or(503)),
        };
    }

    // 3. Check explicit and built-in geo-block markers in body & redirect Location
    let matches_custom_geo = spec.geo_block_markers.iter().any(|m| {
        let ml = m.trim().to_ascii_lowercase();
        !ml.is_empty()
            && (body_str_lower.contains(&ml)
                || location_lower.as_deref().is_some_and(|l| l.contains(&ml)))
    });
    let matches_default_geo = DEFAULT_GEO_MARKERS.iter().any(|m| {
        body_str_lower.contains(m) || location_lower.as_deref().is_some_and(|l| l.contains(m))
    });
    let geo_redirect = spec.check_geo_block
        && status.is_some_and(|s| (300..=399).contains(&s))
        && location_lower.as_deref().is_some_and(|loc| {
            loc.contains("/unavailable")
                || loc.contains("unsupported")
                || loc.contains("geo")
                || (expected_host.contains("gemini.google.com") && loc.contains("/faq"))
        });

    if matches_custom_geo || matches_default_geo || geo_redirect || status == Some(451) {
        return L7ProbeOutcome {
            ok: false,
            http_status: status,
            body_kb,
            stalled_16k: false,
            http_dpi_redirect: false,
            root_cause: BlockRootCause::ServiceGeoBlocked,
            detail: format!("Service geo-blocked (HTTP {})", status.unwrap_or(403)),
        };
    }

    // 3. Check ISP DPI HTTP redirect (when not a normal CDN/same-host/auth redirect)
    if let Some(ref loc) = location_lower {
        if status.is_some_and(|s| (300..=399).contains(&s))
            && (loc.contains("warning")
                || loc.contains("block")
                || loc.contains("zapret")
                || loc.contains("eais")
                || loc.contains("rkn"))
        {
            return L7ProbeOutcome {
                ok: false,
                http_status: status,
                body_kb,
                stalled_16k: false,
                http_dpi_redirect: true,
                root_cause: BlockRootCause::PathDpiTls,
                detail: "ISP block page redirect detected".to_string(),
            };
        }
    }

    // 4. Generic 403 geo-block when check_geo_block is requested and 403 is not explicitly allowed
    if spec.check_geo_block && status == Some(403) && !spec.ok_http_statuses.contains(&403) {
        return L7ProbeOutcome {
            ok: false,
            http_status: status,
            body_kb,
            stalled_16k: false,
            http_dpi_redirect: false,
            root_cause: BlockRootCause::ServiceGeoBlocked,
            detail: "HTTP 403 region/access refusal".to_string(),
        };
    }

    // 5. Check 16-20 KB body transfer completion when requested
    if spec.check_body_20kb {
        let done = evaluate_http_body_probe_completion(raw, L7_PROBE_CAP_BYTES, eof_or_close);
        if done != Some(true) {
            return L7ProbeOutcome {
                ok: false,
                http_status: status,
                body_kb,
                stalled_16k: true,
                http_dpi_redirect: false,
                root_cause: BlockRootCause::PathDpi16kThrottle,
                detail: format!("Body stalled at {body_kb} KB (16KB throttle)"),
            };
        }
    }

    // 6. Check HTTP status acceptance
    let status_ok = match status {
        Some(code) if !spec.ok_http_statuses.is_empty() => spec.ok_http_statuses.contains(&code),
        Some(code) => (200..=404).contains(&code),
        None => false,
    };

    if status_ok {
        L7ProbeOutcome {
            ok: true,
            http_status: status,
            body_kb,
            stalled_16k: false,
            http_dpi_redirect: false,
            root_cause: BlockRootCause::None,
            detail: format!("L7 HTTP {} OK", status.unwrap_or(200)),
        }
    } else {
        L7ProbeOutcome {
            ok: false,
            http_status: status,
            body_kb,
            stalled_16k: false,
            http_dpi_redirect: false,
            root_cause: if matches!(status, Some(401 | 407 | 429)) {
                BlockRootCause::ServiceOutage
            } else if spec.check_geo_block {
                BlockRootCause::ServiceGeoBlocked
            } else {
                BlockRootCause::PathDpiTls
            },
            detail: format!("Unexpected HTTP status {:?}", status),
        }
    }
}

/// Builds an HTTP/1.1 GET probe request including standard browser Fetch Metadata headers
/// so CDN edges (e.g. Meta/WhatsApp) treat it like a normal navigation request.
pub fn build_l7_http_get_request(host: &str, path: &str) -> String {
    let norm_path = if path.trim().is_empty() { "/" } else { path };
    format!(
        "GET {norm_path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36\r\nAccept: text/html,application/json;q=0.9,*/*;q=0.8\r\nAccept-Language: en-US,en;q=0.9\r\nAccept-Encoding: identity\r\nSec-Fetch-Dest: document\r\nSec-Fetch-Mode: navigate\r\nSec-Fetch-Site: none\r\nConnection: close\r\n\r\n"
    )
}

/// Sends an HTTP GET over an established TLS stream and runs full L7 root-cause classification.
pub async fn probe_tls_http_l7<S>(
    tls: &mut S,
    host: &str,
    spec: &L7ProbeSpec,
    timeout: Duration,
) -> L7ProbeOutcome
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    if host.eq_ignore_ascii_case(crate::gateway::HOST) {
        return crate::gateway::probe(tls, timeout).await;
    }
    let req = build_l7_http_get_request(host, &spec.http_path);
    if tokio::time::timeout(timeout, tls.write_all(req.as_bytes()))
        .await
        .is_err()
    {
        return L7ProbeOutcome {
            ok: false,
            http_status: None,
            body_kb: 0,
            stalled_16k: false,
            http_dpi_redirect: false,
            root_cause: BlockRootCause::PathDpiTls,
            detail: "HTTP request write timed out".to_string(),
        };
    }
    let _ = tls.flush().await;

    let mut raw = Vec::with_capacity(L7_PROBE_CAP_BYTES.min(24_576));
    let mut buf = [0u8; 4096];
    let deadline = tokio::time::Instant::now() + timeout;
    let mut eof = false;

    loop {
        if raw.len() >= L7_PROBE_CAP_BYTES {
            break;
        }
        if !spec.check_body_20kb {
            if let Some(hdr_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                if raw.len() >= hdr_end + 4 + 2048 {
                    break;
                }
                if evaluate_http_body_probe_completion(&raw, 4096, false) == Some(true) {
                    break;
                }
            }
        } else if evaluate_http_body_probe_completion(&raw, L7_PROBE_CAP_BYTES, false) == Some(true)
        {
            break;
        }

        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            if raw.is_empty() {
                return L7ProbeOutcome {
                    ok: false,
                    http_status: None,
                    body_kb: 0,
                    stalled_16k: false,
                    http_dpi_redirect: false,
                    root_cause: BlockRootCause::PathDpiTls,
                    detail: "L7 HTTP response timed out".to_string(),
                };
            }
            break;
        }
        match tokio::time::timeout(rem, tls.read(&mut buf)).await {
            Ok(Ok(0)) => {
                eof = true;
                break;
            }
            Ok(Ok(n)) => raw.extend_from_slice(&buf[..n]),
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                eof = true;
                break;
            }
            Ok(Err(e)) => {
                if raw.is_empty() {
                    return L7ProbeOutcome {
                        ok: false,
                        http_status: None,
                        body_kb: 0,
                        stalled_16k: false,
                        http_dpi_redirect: false,
                        root_cause: BlockRootCause::PathDpiTls,
                        detail: format!("L7 read failed ({e})"),
                    };
                }
                eof = true;
                break;
            }
            Err(_) => {
                if raw.is_empty() {
                    return L7ProbeOutcome {
                        ok: false,
                        http_status: None,
                        body_kb: 0,
                        stalled_16k: false,
                        http_dpi_redirect: false,
                        root_cause: BlockRootCause::PathDpiTls,
                        detail: "L7 HTTP read timed out".to_string(),
                    };
                }
                break;
            }
        }
    }

    classify_l7_http_response(&raw, host, spec, eof)
}

#[derive(Debug, Clone)]
pub struct ActiveSmartDns {
    pub provider: SmartDnsProvider,
    pub rtt_ms: u32,
    pub differs_from_clean: bool,
}

/// Phase A: Fast parallel filter across all enabled Smart DNS providers.
/// Rejects dead providers, private-IP hijacks, TLS MITM, and non-proxying pass-through resolvers.
pub async fn filter_working_smart_dns(
    catalog: &[SmartDnsProvider],
    bootstrap_doh: &[(SocketAddr, &str, &str)],
    canary_host: &str,
    timeout: Duration,
    protector: SharedProtector,
) -> Vec<ActiveSmartDns> {
    let tls = TlsClientProfile::default();
    let compat = LocalCompatProfile::default();

    // Baseline Clean DoH resolution for the canary domain
    let mut clean_ips = HashSet::new();
    if let Ok(q) = build_dns_query(0x52a1, canary_host, 1) {
        for &(doh_sa, doh_host, doh_path) in bootstrap_doh.iter().take(2) {
            if let Ok(resp) = resolve_dns_doh(
                doh_sa,
                doh_host,
                doh_path,
                &q,
                &tls,
                timeout,
                protector.as_ref(),
            )
            .await
            {
                if let Some((ips, _)) = extract_dns_answers(&resp) {
                    for ip in ips {
                        if !is_private_or_lan_ip(ip) {
                            clean_ips.insert(ip);
                        }
                    }
                    if !clean_ips.is_empty() {
                        break;
                    }
                }
            }
        }
    }

    let mut set = JoinSet::new();
    for provider in catalog.iter().filter(|p| p.enabled).cloned() {
        let doh_vec: Vec<(SocketAddr, String, String)> = bootstrap_doh
            .iter()
            .map(|(sa, h, p)| (*sa, (*h).to_string(), (*p).to_string()))
            .collect();
        let canary = canary_host.to_string();
        let tls_c = tls.clone();
        let compat_c = compat.clone();
        let prot_c = Arc::clone(&protector);
        let clean_c = clean_ips.clone();
        set.spawn(async move {
            let doh_refs: Vec<(SocketAddr, &str, &str)> = doh_vec
                .iter()
                .map(|(sa, h, p)| (*sa, h.as_str(), p.as_str()))
                .collect();
            let Ok(query) = build_dns_query(0x52a2, &canary, 1) else {
                return None;
            };
            let started = Instant::now();
            let (resp, _) = resolve_dns_via_smart_provider(
                &provider,
                &query,
                &doh_refs,
                &tls_c,
                &compat_c,
                timeout,
                prot_c.as_ref(),
            )
            .await
            .ok()?;
            let rtt_ms = started.elapsed().as_millis() as u32;
            let (ips, _) = extract_dns_answers(&resp)?;
            let valid_ips: Vec<IpAddr> = ips
                .into_iter()
                .filter(|ip| !is_private_or_lan_ip(*ip) && (!provider.prefer_ipv4 || ip.is_ipv4()))
                .collect();
            if valid_ips.is_empty() {
                return None;
            }
            let differs_from_clean =
                clean_c.is_empty() || valid_ips.iter().any(|ip| !clean_c.contains(ip));
            Some(ActiveSmartDns {
                provider,
                rtt_ms,
                differs_from_clean,
            })
        });
    }

    let mut out = Vec::new();
    while let Some(res) = set.join_next().await {
        if let Ok(Some(item)) = res {
            out.push(item);
        }
    }
    out.sort_by_key(|a| (!a.differs_from_clean, a.rtt_ms));
    out
}

#[derive(Debug, Clone)]
pub struct SmartDnsWin {
    pub provider_id: String,
    pub used_desync: Option<DesyncStrategy>,
    pub rtt_ms: u32,
}

/// Phase B: End-to-end L7 verification of top Smart DNS candidates for a target, returning up to 2 winners (#1 + backup).
#[allow(clippy::too_many_arguments)]
pub async fn probe_target_via_smart_dns(
    candidates: &[ActiveSmartDns],
    bootstrap_doh: &[(SocketAddr, &str, &str)],
    host: &str,
    port: u16,
    l7_spec: &L7ProbeSpec,
    desync_hint: Option<DesyncStrategy>,
    compat: &LocalCompatProfile,
    timeout: Duration,
    protector: SharedProtector,
) -> Vec<SmartDnsWin> {
    let tls = TlsClientProfile::default();
    let prioritized: Vec<&ActiveSmartDns> = candidates
        .iter()
        .filter(|c| c.differs_from_clean)
        .take(6)
        .chain(candidates.iter().filter(|c| !c.differs_from_clean).take(2))
        .take(6)
        .collect();

    let mut set = JoinSet::new();
    for cand in prioritized {
        let provider = cand.provider.clone();
        let doh_vec: Vec<(SocketAddr, String, String)> = bootstrap_doh
            .iter()
            .map(|(sa, h, p)| (*sa, (*h).to_string(), (*p).to_string()))
            .collect();
        let host_c = host.to_string();
        let l7_c = l7_spec.clone();
        let tls_c = tls.clone();
        let compat_c = compat.clone();
        let prot_c = Arc::clone(&protector);
        set.spawn(async move {
            let doh_refs: Vec<(SocketAddr, &str, &str)> = doh_vec
                .iter()
                .map(|(sa, h, p)| (*sa, h.as_str(), p.as_str()))
                .collect();
            let query = build_dns_query(0x63a1, &host_c, 1).ok()?;
            let (resp, _) = resolve_dns_via_smart_provider(
                &provider,
                &query,
                &doh_refs,
                &tls_c,
                &compat_c,
                timeout.min(Duration::from_millis(1400)),
                prot_c.as_ref(),
            )
            .await
            .ok()?;
            let (ips, _) = extract_dns_answers(&resp)?;
            let ip = ips
                .into_iter()
                .find(|ip| !is_private_or_lan_ip(*ip) && (!provider.prefer_ipv4 || ip.is_ipv4()))?;

            // Try direct TLS first, unless we already know path needs DPI desync;
            // if direct TLS fails with non-Cert error, retry with desync_hint or RawSplitSni.
            let strat_order: [Option<DesyncStrategy>; 2] = if let Some(h) = desync_hint {
                [Some(h), None]
            } else {
                [None, Some(DesyncStrategy::RawSplitSni)]
            };

            for strat_opt in strat_order {
                let started = Instant::now();
                let mss = strat_opt.and_then(|s| strategy_tcp_mss(s, &compat_c));
                let win = strat_opt.and_then(strategy_tcp_window_clamp);
                let Ok(tcp) = connect_tcp_protected_with_opts(
                    SocketAddr::new(ip, port),
                    timeout,
                    prot_c.as_ref(),
                    true,
                    mss,
                    win,
                )
                .await
                else {
                    continue;
                };

                let (mut tls_stream, used_strat) = match strat_opt {
                    Some(strat) => {
                        let wrapped =
                            DesyncFirstWriteStream::with_strategy(tcp, compat_c.clone(), strat);
                        match connect_tls_stream(wrapped, &host_c, &tls_c, timeout).await {
                            Ok(s) => (
                                Box::new(s) as Box<dyn crate::wss_relay::AsyncIoStream>,
                                Some(strat),
                            ),
                            Err(TransportError::TlsCert(_)) => return None,
                            Err(_) => continue,
                        }
                    }
                    None => match connect_tls_stream(tcp, &host_c, &tls_c, timeout).await {
                        Ok(s) => (
                            Box::new(s) as Box<dyn crate::wss_relay::AsyncIoStream>,
                            None,
                        ),
                        Err(TransportError::TlsCert(_)) => return None,
                        Err(_) => continue,
                    },
                };

                let l7 = probe_tls_http_l7(&mut tls_stream, &host_c, &l7_c, timeout).await;
                if l7.ok {
                    return Some(SmartDnsWin {
                        provider_id: provider.id.clone(),
                        used_desync: used_strat,
                        rtt_ms: started.elapsed().as_millis() as u32,
                    });
                }
                // Geo-blocked / WAF-blocked on this Smart DNS IP -> don't retry desync on same IP
                if matches!(
                    l7.root_cause,
                    BlockRootCause::ServiceGeoBlocked | BlockRootCause::ServiceWafChallenge
                ) {
                    return None;
                }
            }
            None
        });
    }

    let mut wins = Vec::new();
    while let Some(res) = set.join_next().await {
        if let Ok(Some(w)) = res {
            wins.push(w);
        }
    }
    wins.sort_by_key(|w| (w.used_desync.is_some(), w.rtt_ms));
    wins.truncate(2);
    wins
}

async fn resolve_node_ip(
    host: &str,
    port: u16,
    bootstrap_doh: &[(SocketAddr, &str, &str)],
    protector: &dyn SocketProtector,
) -> Option<SocketAddr> {
    if let Ok(ip) = host.trim().parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, port));
    }
    let tls = TlsClientProfile::default();
    if let Ok(q) = build_dns_query(0x319a, host, 1) {
        for &(doh_sa, doh_host, doh_path) in bootstrap_doh.iter().take(2) {
            if let Ok(resp) = resolve_dns_doh(
                doh_sa,
                doh_host,
                doh_path,
                &q,
                &tls,
                Duration::from_millis(1200),
                protector,
            )
            .await
            {
                if let Some((ips, _)) = extract_dns_answers(&resp) {
                    if let Some(ip) = ips.into_iter().find(|ip| !is_private_or_lan_ip(*ip)) {
                        return Some(SocketAddr::new(ip, port));
                    }
                }
            }
        }
    }
    if let Ok(Ok(mut addrs)) = tokio::time::timeout(
        Duration::from_millis(1500),
        tokio::net::lookup_host((host, port)),
    )
    .await
    {
        return addrs.next();
    }
    None
}

/// Tests reachability & L7 unblocking of `(target_host, target_port)` through a user-configured external proxy or WSS relay node.
#[allow(clippy::too_many_arguments)]
pub async fn probe_target_via_external_node(
    node: &NodeConfig,
    secrets: &SecretBundle,
    bootstrap_doh: &[(SocketAddr, &str, &str)],
    target_host: &str,
    target_port: u16,
    l7_spec: &L7ProbeSpec,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Result<(u32, bool), String> {
    if !node.enabled {
        return Err("node_disabled".to_string());
    }
    let started = Instant::now();
    let tls = TlsClientProfile::default();
    let proxy_target = ProxyTarget::Domain {
        host: target_host.to_string(),
        port: target_port,
    };

    match &node.kind {
        NodeKind::Socks5(s5) => {
            let addr = resolve_node_ip(&s5.host, s5.port, bootstrap_doh, protector)
                .await
                .ok_or_else(|| "proxy_dns_failed".to_string())?;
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
            let tcp = socks5_connect(addr, &proxy_target, auth, timeout, protector)
                .await
                .map_err(|e| e.to_string())?;
            let mut inner_tls = connect_tls_stream(tcp, target_host, &tls, timeout)
                .await
                .map_err(|e| e.to_string())?;
            let l7 = probe_tls_http_l7(&mut inner_tls, target_host, l7_spec, timeout).await;
            if l7.ok {
                Ok((started.elapsed().as_millis() as u32, false))
            } else {
                Err(l7.detail)
            }
        }
        NodeKind::HttpProxy(hp) => {
            let addr = resolve_node_ip(&hp.host, hp.port, bootstrap_doh, protector)
                .await
                .ok_or_else(|| "proxy_dns_failed".to_string())?;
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
            let tcp = http_connect(addr, &proxy_target, auth, timeout, protector)
                .await
                .map_err(|e| e.to_string())?;
            let mut inner_tls = connect_tls_stream(tcp, target_host, &tls, timeout)
                .await
                .map_err(|e| e.to_string())?;
            let l7 = probe_tls_http_l7(&mut inner_tls, target_host, l7_spec, timeout).await;
            if l7.ok {
                Ok((started.elapsed().as_millis() as u32, false))
            } else {
                Err(l7.detail)
            }
        }
        NodeKind::HttpsProxy(hsp) => {
            let addr = resolve_node_ip(&hsp.host, hsp.port, bootstrap_doh, protector)
                .await
                .ok_or_else(|| "proxy_dns_failed".to_string())?;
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
            let tunnel = https_connect(
                addr,
                sni,
                &proxy_target,
                auth,
                &outer_tls,
                timeout,
                protector,
            )
            .await
            .map_err(|e| e.to_string())?;
            let mut inner_tls = connect_tls_stream(tunnel, target_host, &tls, timeout)
                .await
                .map_err(|e| e.to_string())?;
            let l7 = probe_tls_http_l7(&mut inner_tls, target_host, l7_spec, timeout).await;
            if l7.ok {
                Ok((started.elapsed().as_millis() as u32, false))
            } else {
                Err(l7.detail)
            }
        }
        NodeKind::WssRelay(wr) => {
            let tok = wr
                .auth_token_ref
                .as_ref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose().to_string());
            let stream = connect_wss_tcp_relay(
                wr,
                target_host,
                target_port,
                tok.as_deref(),
                &tls,
                &LocalCompatProfile::default(),
                timeout,
                protector,
            )
            .await
            .map_err(|e| e.to_string())?;
            let mut inner_tls = connect_tls_stream(stream, target_host, &tls, timeout)
                .await
                .map_err(|e| e.to_string())?;
            let l7 = probe_tls_http_l7(&mut inner_tls, target_host, l7_spec, timeout).await;
            if l7.ok {
                Ok((started.elapsed().as_millis() as u32, true))
            } else {
                Err(l7.detail)
            }
        }
        NodeKind::Direct | NodeKind::LocalCompat(_) | NodeKind::WireGuard(_) => {
            Err("unsupported_external_probe_kind".to_string())
        }
    }
}

/// Helper keeping clippy clean for strategy conversion.
pub fn desync_mode_from_strategy_opt(strat: Option<DesyncStrategy>) -> Option<TcpDesyncMode> {
    strat.map(strategy_to_desync_mode)
}

/// Maps `DesyncStrategy` name for summary/progress labels.
pub fn strategy_label_opt(strat: Option<DesyncStrategy>) -> Option<String> {
    strat.map(|s| strategy_name(s).to_string())
}

/// Helper to probe legacy 20KB check cleanly when L7 spec isn't set.
pub async fn probe_tls_body_compat<S>(
    tls: &mut crate::TlsStream<S>,
    host: &str,
    timeout: Duration,
) -> (bool, u32)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    probe_tls_body_20kb(tls, host, timeout).await
}

/// Pure helper checking if a strategy name maps to a `DesyncStrategy`.
pub fn parse_desync_strategy_name(name: &str) -> Option<DesyncStrategy> {
    match name {
        "raw_split" => Some(DesyncStrategy::RawSplitSni),
        "raw_multisplit" => Some(DesyncStrategy::RawMultiSplitSni),
        "mss_split" => Some(DesyncStrategy::MssSplitSni),
        "split1_oob_sni" => Some(DesyncStrategy::Split1OobSni),
        "split1_disorder_sni" => Some(DesyncStrategy::Split1DisorderSni),
        "disorder1_tlsrec_sni" => Some(DesyncStrategy::Disorder1TlsRecSni),
        "host_fake_split" => Some(DesyncStrategy::HostFakeSplit),
        "fake_ttl3_tlsrec_oob" => Some(DesyncStrategy::FakeTtl3TlsRecOob),
        "multi_disorder_sni" => Some(DesyncStrategy::MultiDisorderSni),
        "winclamp_mss_disorder" => Some(DesyncStrategy::WinClampMssDisorder),
        "early_two" => Some(DesyncStrategy::EarlyTwo),
        "early_four" => Some(DesyncStrategy::EarlyFour),
        "early_name" => Some(DesyncStrategy::EarlyName),
        "early_two_paced" => Some(DesyncStrategy::EarlyTwoPaced),
        "early_four_paced" => Some(DesyncStrategy::EarlyFourPaced),
        "early_name_paced" => Some(DesyncStrategy::EarlyNamePaced),
        "split" => Some(DesyncStrategy::MultiSplitSniTlsRec),
        "raw_oob" => Some(DesyncStrategy::RawOobSni),
        "raw_disorder" => Some(DesyncStrategy::RawDisorderSni),
        "disorder" => Some(DesyncStrategy::DisorderTlsRec),
        "oob" => Some(DesyncStrategy::OobTlsRec),
        "disoob" => Some(DesyncStrategy::DisOobTlsRec),
        "oob_pos1" => Some(DesyncStrategy::OobPos1),
        "fake_ttl_tlsrec" => Some(DesyncStrategy::FakeTtlTlsRec),
        "fake_ttl_oob" => Some(DesyncStrategy::FakeTtlOob),
        "hybrid_tlsrec_oob" => Some(DesyncStrategy::HybridTlsRecOob),
        "hybrid_mss_oob" => Some(DesyncStrategy::HybridMssOob),
        "hybrid_disorder_tlsrec" => Some(DesyncStrategy::HybridDisorderMultiTlsRec),
        "oob_multisplit" => Some(DesyncStrategy::OobMultiSplit),
        "ttl2_disorder_mss" => Some(DesyncStrategy::Ttl2DisorderMss),
        "ttl3_disorder_oob" => Some(DesyncStrategy::Ttl3DisorderOob),
        "tlsrec_ver_fuzz" => Some(DesyncStrategy::TlsRecVerFuzzSni),
        "sni_micro_ladder" => Some(DesyncStrategy::SniMicroLadder),
        "hybrid_winclamp_oob" => Some(DesyncStrategy::HybridWinClampOob),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn l7_classifier_distinguishes_openai_401_ok_from_403_geoblock_and_waf() {
        let openai_spec = L7ProbeSpec {
            http_path: "/v1/models".to_string(),
            ok_http_statuses: vec![401, 200],
            geo_block_markers: vec!["unsupported_country_region_territory".to_string()],
            check_geo_block: true,
            check_body_20kb: false,
        };

        let ok_401 = b"HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\n\r\n{\"error\":{\"code\":\"invalid_request_error\"}}";
        let res_ok = classify_l7_http_response(ok_401, "api.openai.com", &openai_spec, true);
        assert!(res_ok.ok);
        assert_eq!(res_ok.root_cause, BlockRootCause::None);
        let other_spec = L7ProbeSpec {
            ok_http_statuses: vec![200],
            ..openai_spec.clone()
        };
        for code in [401, 407, 429] {
            let raw = format!("HTTP/1.1 {code} denied\r\n\r\n");
            let denied =
                classify_l7_http_response(raw.as_bytes(), "api.example", &other_spec, true);
            assert!(!denied.ok);
            assert_eq!(denied.root_cause, BlockRootCause::ServiceOutage);
        }

        let geo_403 = b"HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\n\r\n{\"error\":{\"code\":\"unsupported_country_region_territory\"}}";
        let res_geo = classify_l7_http_response(geo_403, "api.openai.com", &openai_spec, true);
        assert!(!res_geo.ok);
        assert_eq!(res_geo.root_cause, BlockRootCause::ServiceGeoBlocked);

        let waf_403 = b"HTTP/1.1 403 Forbidden\r\ncf-mitigated: challenge\r\n\r\nJust a moment...";
        let res_waf = classify_l7_http_response(waf_403, "chatgpt.com", &openai_spec, true);
        assert!(!res_waf.ok);
        assert_eq!(res_waf.root_cause, BlockRootCause::ServiceWafChallenge);
    }

    #[test]
    fn l7_classifier_handles_google_ai_403_api_key_vs_location_geoblock() {
        let gemini_spec = L7ProbeSpec {
            http_path: "/v1beta/models".to_string(),
            ok_http_statuses: vec![200, 400, 403],
            geo_block_markers: vec!["user location is not supported".to_string()],
            check_geo_block: true,
            check_body_20kb: false,
        };

        let key_err = b"HTTP/1.1 403 Forbidden\r\n\r\n{\"error\":{\"message\":\"Method doesn't allow unregistered callers.\"}}";
        let ok_res = classify_l7_http_response(
            key_err,
            "generativelanguage.googleapis.com",
            &gemini_spec,
            true,
        );
        assert!(ok_res.ok);
        assert_eq!(ok_res.root_cause, BlockRootCause::None);

        let geo_err = b"HTTP/1.1 400 Bad Request\r\n\r\n{\"error\":{\"message\":\"User location is not supported for the API use.\"}}";
        let bad_res = classify_l7_http_response(
            geo_err,
            "generativelanguage.googleapis.com",
            &gemini_spec,
            true,
        );
        assert!(!bad_res.ok);
        assert_eq!(bad_res.root_cause, BlockRootCause::ServiceGeoBlocked);
    }

    #[test]
    fn l7_classifier_detects_meta_ai_geoblock_and_16kb_throttle() {
        let meta_spec = L7ProbeSpec {
            http_path: "/".to_string(),
            ok_http_statuses: vec![200, 301, 302],
            geo_block_markers: vec!["isn't available yet in your country".to_string()],
            check_geo_block: true,
            check_body_20kb: false,
        };
        let meta_geo =
            b"HTTP/1.1 200 OK\r\n\r\n<html>Meta AI isn't available yet in your country</html>";
        let r1 = classify_l7_http_response(meta_geo, "www.meta.ai", &meta_spec, true);
        assert!(!r1.ok);
        assert_eq!(r1.root_cause, BlockRootCause::ServiceGeoBlocked);

        let yt_spec = L7ProbeSpec {
            http_path: "/".to_string(),
            ok_http_statuses: Vec::new(),
            geo_block_markers: Vec::new(),
            check_geo_block: false,
            check_body_20kb: true,
        };
        let mut partial = b"HTTP/1.1 200 OK\r\nContent-Length: 50000\r\n\r\n".to_vec();
        partial.resize(partial.len() + 16_384, b'x');
        let r2 = classify_l7_http_response(&partial, "i.ytimg.com", &yt_spec, true);
        assert!(!r2.ok);
        assert_eq!(r2.root_cause, BlockRootCause::PathDpi16kThrottle);
        assert!(r2.stalled_16k);
    }

    #[test]
    fn l7_classifier_marks_5xx_as_service_outage_but_cf_challenge_503_as_waf() {
        let spec = L7ProbeSpec {
            http_path: "/".to_string(),
            ok_http_statuses: vec![200],
            geo_block_markers: Vec::new(),
            check_geo_block: true,
            check_body_20kb: false,
        };
        let outage = b"HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/html\r\n\r\nBad Gateway";
        let out_res = classify_l7_http_response(outage, "chatgpt.com", &spec, true);
        assert!(!out_res.ok);
        assert_eq!(out_res.root_cause, BlockRootCause::ServiceOutage);

        let cf_waf_503 =
            b"HTTP/1.1 503 Service Temporarily Unavailable\r\ncf-mitigated: challenge\r\n\r\nJust a moment...";
        let waf_res = classify_l7_http_response(cf_waf_503, "chatgpt.com", &spec, true);
        assert!(!waf_res.ok);
        assert_eq!(waf_res.root_cause, BlockRootCause::ServiceWafChallenge);
    }

    #[test]
    fn l7_http_request_includes_fetch_metadata_and_accepts_whatsapp_statuses() {
        let req = build_l7_http_get_request("www.whatsapp.com", "/");
        assert!(req.starts_with("GET / HTTP/1.1\r\nHost: www.whatsapp.com\r\n"));
        assert!(req.contains("Accept-Language: en-US,en;q=0.9\r\n"));
        assert!(req.contains("Sec-Fetch-Dest: document\r\n"));
        assert!(req.contains("Sec-Fetch-Mode: navigate\r\n"));
        assert!(req.contains("Sec-Fetch-Site: none\r\n"));
        assert!(req.contains("Accept-Encoding: identity\r\n"));
        assert!(req.contains("Connection: close\r\n"));
        assert_eq!(
            build_l7_http_get_request("www.whatsapp.com", "   ")
                .lines()
                .next(),
            Some("GET / HTTP/1.1")
        );

        let mmg_spec = L7ProbeSpec {
            http_path: "/".to_string(),
            ok_http_statuses: vec![200, 301, 302, 400, 401, 403, 404, 405, 410],
            geo_block_markers: Vec::new(),
            check_geo_block: false,
            check_body_20kb: false,
        };
        for raw in [
            b"HTTP/1.1 404 default_vip_404\r\nContent-Length: 10\r\n\r\n0123456789".as_slice(),
            b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n".as_slice(),
            b"HTTP/1.1 410 Gone\r\nContent-Length: 0\r\n\r\n".as_slice(),
        ] {
            let out = classify_l7_http_response(raw, "mmg.whatsapp.net", &mmg_spec, true);
            assert!(out.ok);
            assert_eq!(out.root_cause, BlockRootCause::None);
        }

        let wa_web_spec = L7ProbeSpec {
            http_path: "/".to_string(),
            ok_http_statuses: vec![200, 301, 302],
            geo_block_markers: Vec::new(),
            check_geo_block: false,
            check_body_20kb: true,
        };
        let mut wa_ok = b"HTTP/1.1 200 OK\r\nContent-Length: 24576\r\n\r\n".to_vec();
        wa_ok.resize(wa_ok.len() + 24_576, b'a');
        let ok_out = classify_l7_http_response(&wa_ok, "www.whatsapp.com", &wa_web_spec, true);
        assert!(ok_out.ok);
        assert_eq!(ok_out.root_cause, BlockRootCause::None);

        let mut wa_stall = b"HTTP/1.1 200 OK\r\nContent-Length: 40000\r\n\r\n".to_vec();
        wa_stall.resize(wa_stall.len() + 16_384, b'a');
        let stall_out =
            classify_l7_http_response(&wa_stall, "www.whatsapp.com", &wa_web_spec, true);
        assert!(!stall_out.ok);
        assert_eq!(stall_out.root_cause, BlockRootCause::PathDpi16kThrottle);

        let unexpected_418 = b"HTTP/1.1 418 I'm a teapot\r\nContent-Length: 0\r\n\r\n";
        let err_out =
            classify_l7_http_response(unexpected_418, "mmg.whatsapp.net", &mmg_spec, true);
        assert!(!err_out.ok);
        assert_eq!(err_out.root_cause, BlockRootCause::PathDpiTls);
    }
}
