use crate::cloudflare_edge::{
    discover_reachable_cloudflare_edge_with_ref, is_cloudflare_ip, CLOUDFLARE_ALT_HTTPS_PORTS,
};
use crate::diagnostics::{evaluate_http_body_probe_completion, probe_tls_body_20kb};
use crate::dns::{
    build_dns_query, extract_dns_answers, resolve_dns_doh, resolve_dns_doh_with_desync_fallback,
    resolve_dns_via_smart_provider,
};
use crate::dns_tunnel::connect_dns_tunnel;
use crate::error::TransportError;
use crate::local_compat::{
    strategy_name, strategy_tcp_mss, strategy_tcp_window_clamp, strategy_to_desync_mode,
    DesyncFirstWriteStream, DesyncStrategy,
};
use crate::proxy::{
    http_connect, http_connect_with_compat, https_connect, https_connect_with_desync,
    socks5_connect, ProxyAuth, ProxyTarget,
};
use crate::proxy_pool::{connect_proxy_pool_cached_with_secrets, ProxyIpPoolCache};
use crate::socket::{connect_tcp_protected_with_opts, SharedProtector, SocketProtector};
use crate::tls::{connect_tls_stream, TlsClientProfile};
use crate::wasm_transport::connect_wasm_transport_with_arc;
use crate::wss_relay::{connect_wss_tcp_relay_with_options, AsyncIoStream};
use crate::xdrive::connect_xdrive_relay_with_secrets;
use crate::xhttp::connect_xhttp_relay_with_options;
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
    pub retry_after: Option<String>,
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
    let Some(hdr_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return L7ProbeOutcome {
            retry_after: None,
            ok: false,
            http_status: None,
            body_kb: 0,
            stalled_16k: false,
            http_dpi_redirect: false,
            root_cause: BlockRootCause::Inconclusive,
            detail: "Truncated or missing HTTP response headers".to_string(),
        };
    };
    let body_len = raw.len() - hdr_end - 4;
    let body_kb = ((body_len + 512) / 1024) as u32;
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
            retry_after: None,
            ok: false,
            http_status: status,
            body_kb,
            stalled_16k: false,
            http_dpi_redirect: false,
            root_cause: BlockRootCause::ServiceWafChallenge,
            detail: format!("WAF/Cloudflare challenge (HTTP {})", status.unwrap_or(403)),
        };
    }

    // A server deadline takes precedence over an interrupted error body.
    if matches!(status, Some(429 | 500..=599)) {
        let delay = head.lines().skip(1).find_map(|line| {
            let (name, value) = line.split_once(':')?;
            let value = value.trim();
            (name.eq_ignore_ascii_case("retry-after")
                && !value.is_empty()
                && value.len() <= 40
                && value
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b' ' | b',' | b':')))
            .then(|| value.to_owned())
        });
        return L7ProbeOutcome {
            retry_after: delay,
            ok: false,
            http_status: status,
            body_kb,
            stalled_16k: false,
            http_dpi_redirect: false,
            root_cause: if status == Some(429) {
                BlockRootCause::ServiceRateLimited
            } else {
                BlockRootCause::ServiceOutage
            },
            detail: format!("HTTP {}", status.unwrap_or_default()),
        };
    }
    // 3. Check explicit and built-in geo-block markers in body & redirect Location
    let matches_custom_geo = spec.geo_block_markers.iter().any(|m| {
        let ml = m.trim().to_ascii_lowercase();
        !ml.is_empty()
            && (body_str_lower.contains(&ml)
                || location_lower.as_deref().is_some_and(|l| l.contains(&ml)))
    });
    let matches_default_geo = spec.check_geo_block
        && DEFAULT_GEO_MARKERS.iter().any(|m| {
            body_str_lower.contains(m) || location_lower.as_deref().is_some_and(|l| l.contains(m))
        });
    let redirect = location_lower
        .as_deref()
        .filter(|_| matches!(status, Some(300..=399)));
    let (redirect_host, path) = redirect
        .map(|loc| {
            let value = loc.split(['?', '#']).next().unwrap_or_default();
            let absolute = value
                .strip_prefix("https://")
                .or_else(|| value.strip_prefix("http://"))
                .or_else(|| value.strip_prefix("//"));
            match absolute {
                Some(rest) => {
                    let (authority, p) = rest.split_once('/').unwrap_or((rest, ""));
                    let host = authority
                        .split_once(':')
                        .map_or(authority, |(h, _)| h)
                        .trim_end_matches('.');
                    (Some(host), p.trim_matches('/'))
                }
                None => (None, value.trim_matches('/')),
            }
        })
        .unwrap_or((None, ""));
    let path_has = |names: &[&str]| path.split('/').any(|seg| names.contains(&seg));
    let geo_redirect = spec.check_geo_block
        && (path_has(&["unavailable", "unsupported", "geo", "geo-blocked"])
            || (expected_host.eq_ignore_ascii_case("gemini.google.com") && path_has(&["faq"])));
    if matches_custom_geo || matches_default_geo || geo_redirect || status == Some(451) {
        return L7ProbeOutcome {
            retry_after: None,
            ok: false,
            http_status: status,
            body_kb,
            stalled_16k: false,
            http_dpi_redirect: false,
            root_cause: BlockRootCause::ServiceGeoBlocked,
            detail: format!("Service geo-blocked (HTTP {})", status.unwrap_or(403)),
        };
    }

    let isp_redirect_labels = ["warning", "block", "zapret", "eais", "rkn"];
    let cross_origin_isp_host = redirect_host.is_some_and(|rh| {
        !rh.is_empty()
            && !rh.eq_ignore_ascii_case(expected_host.trim_end_matches('.'))
            && rh
                .split('.')
                .any(|label| isp_redirect_labels.contains(&label))
    });
    if path_has(&isp_redirect_labels) || cross_origin_isp_host {
        return L7ProbeOutcome {
            retry_after: None,
            ok: false,
            http_status: status,
            body_kb,
            stalled_16k: false,
            http_dpi_redirect: true,
            root_cause: BlockRootCause::PathDpiTls,
            detail: "Redirect to a possible block page".to_owned(),
        };
    }
    let accepted = match status {
        Some(code) if !spec.ok_http_statuses.is_empty() => spec.ok_http_statuses.contains(&code),
        Some(code) => (200..400).contains(&code),
        None => false,
    };
    if !accepted {
        return L7ProbeOutcome {
            retry_after: None,
            ok: false,
            http_status: status,
            body_kb,
            stalled_16k: false,
            http_dpi_redirect: false,
            root_cause: if matches!(status, Some(400..=499)) {
                BlockRootCause::ServiceAccessDenied
            } else {
                BlockRootCause::Inconclusive
            },
            detail: format!("Unexpected HTTP status {status:?}"),
        };
    }
    let complete = !spec.check_body_20kb
        || evaluate_http_body_probe_completion(raw, L7_PROBE_CAP_BYTES, eof_or_close) == Some(true);
    let stalled_16k = !complete
        && ((15_360..=17_408).contains(&raw.len()) || (15_360..=17_408).contains(&body_len));
    L7ProbeOutcome {
        retry_after: None,
        ok: complete,
        http_status: status,
        body_kb,
        stalled_16k,
        http_dpi_redirect: false,
        root_cause: if complete {
            BlockRootCause::None
        } else if stalled_16k {
            BlockRootCause::PathDpi16kThrottle
        } else {
            BlockRootCause::Inconclusive
        },
        detail: if complete {
            format!("L7 HTTP {} OK", status.unwrap_or_default())
        } else {
            format!("Incomplete HTTP body after {body_len} bytes")
        },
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
    match tokio::time::timeout(timeout, async {
        tls.write_all(req.as_bytes()).await?;
        tls.flush().await
    })
    .await
    {
        Ok(Ok(())) => {}
        Err(_) => {
            return L7ProbeOutcome {
                retry_after: None,
                ok: false,
                http_status: None,
                body_kb: 0,
                stalled_16k: false,
                http_dpi_redirect: false,
                root_cause: BlockRootCause::Inconclusive,
                detail: "HTTP request write timed out".to_string(),
            };
        }
        Ok(Err(e)) => {
            return L7ProbeOutcome {
                retry_after: None,
                ok: false,
                http_status: None,
                body_kb: 0,
                stalled_16k: false,
                http_dpi_redirect: false,
                root_cause: BlockRootCause::Inconclusive,
                detail: format!("HTTP request write failed: {e}"),
            };
        }
    }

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
                let target_cap = (hdr_end + 4 + 2048).min(L7_PROBE_CAP_BYTES);
                if raw.len() >= target_cap {
                    break;
                }
                if evaluate_http_body_probe_completion(&raw, target_cap, false) == Some(true) {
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
                    retry_after: None,
                    ok: false,
                    http_status: None,
                    body_kb: 0,
                    stalled_16k: false,
                    http_dpi_redirect: false,
                    root_cause: BlockRootCause::Inconclusive,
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
                        retry_after: None,
                        ok: false,
                        http_status: None,
                        body_kb: 0,
                        stalled_16k: false,
                        http_dpi_redirect: false,
                        root_cause: BlockRootCause::Inconclusive,
                        detail: format!("L7 read failed ({e})"),
                    };
                }
                // Non-EOF I/O error (e.g. TCP RST mid-body) must NOT be treated as clean close.
                eof = false;
                break;
            }
            Err(_) => {
                if raw.is_empty() {
                    return L7ProbeOutcome {
                        retry_after: None,
                        ok: false,
                        http_status: None,
                        body_kb: 0,
                        stalled_16k: false,
                        http_dpi_redirect: false,
                        root_cause: BlockRootCause::Inconclusive,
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
    for qtype in [1u16, 28u16] {
        if let Ok(q) = build_dns_query(0x319a, host, qtype) {
            for &(doh_sa, doh_host, doh_path) in bootstrap_doh.iter().take(2) {
                if let Ok(resp) = resolve_dns_doh_with_desync_fallback(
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
    }
    if let Ok(Ok(addrs)) = tokio::time::timeout(
        Duration::from_millis(1500),
        tokio::net::lookup_host((host, port)),
    )
    .await
    {
        return addrs.into_iter().find(|sa| !is_private_or_lan_ip(sa.ip()));
    }
    None
}

/// Result metadata when an external proxy or WSS relay unlocks Layer 3 (optionally stacked
/// atop Layer 1 clean-edge IP/port override and Layer 2 outer DPI desync).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalProbeSuccess {
    pub rtt_ms: u32,
    pub used_relay: bool,
    pub used_outer_desync: Option<DesyncStrategy>,
    pub used_edge_ip: Option<IpAddr>,
    pub used_edge_port: Option<u16>,
    pub used_cf_edge: bool,
}

/// Classified failure from trying an external proxy or WSS relay node so the lock-picker can
/// tell apart Layer 1 (outer unreachable), Layer 2 (outer TLS/DPI), proxy auth, and Layer 3 (inner response).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExternalProbeError {
    OuterUnreachable(String),
    OuterAuth(String),
    OuterTlsOrDpi(String),
    InnerGeoBlocked(String),
    InnerWafBlocked(String),
    InnerServiceResponse {
        http_status: Option<u16>,
        retry_after: Option<String>,
        root_cause: BlockRootCause,
        detail: String,
    },
    InnerOther(String),
}

impl ExternalProbeError {
    pub fn into_message(self) -> String {
        match self {
            Self::OuterUnreachable(m)
            | Self::OuterAuth(m)
            | Self::OuterTlsOrDpi(m)
            | Self::InnerGeoBlocked(m)
            | Self::InnerWafBlocked(m)
            | Self::InnerServiceResponse { detail: m, .. }
            | Self::InnerOther(m) => m,
        }
    }
}

const OUTER_HTTPS_PROXY_DESYNC_CASCADE: [DesyncStrategy; 6] = [
    DesyncStrategy::RawSplitSni,
    DesyncStrategy::EarlyTwo,
    DesyncStrategy::EarlyName,
    DesyncStrategy::RawOobSni,
    DesyncStrategy::EarlyTwoHold,
    DesyncStrategy::EarlyNameHold,
];

fn classify_inner_l7_err(outcome: &L7ProbeOutcome) -> ExternalProbeError {
    match outcome.root_cause {
        BlockRootCause::ServiceGeoBlocked => {
            ExternalProbeError::InnerGeoBlocked(outcome.detail.clone())
        }
        BlockRootCause::ServiceWafChallenge => {
            ExternalProbeError::InnerWafBlocked(outcome.detail.clone())
        }
        BlockRootCause::ServiceRateLimited
        | BlockRootCause::ServiceOutage
        | BlockRootCause::ServiceAccessDenied => ExternalProbeError::InnerServiceResponse {
            http_status: outcome.http_status,
            retry_after: outcome.retry_after.clone(),
            root_cause: outcome.root_cause,
            detail: outcome.detail.clone(),
        },
        _ => ExternalProbeError::InnerOther(outcome.detail.clone()),
    }
}

fn classify_outer_transport_err(err: TransportError) -> ExternalProbeError {
    match err {
        TransportError::Timeout(m) => ExternalProbeError::OuterTlsOrDpi(m),
        TransportError::Auth(m) => ExternalProbeError::OuterAuth(m),
        TransportError::TlsCert(m) => ExternalProbeError::OuterUnreachable(m),
        TransportError::Io(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionRefused
                    | std::io::ErrorKind::NetworkUnreachable
                    | std::io::ErrorKind::HostUnreachable
            ) =>
        {
            ExternalProbeError::OuterUnreachable(e.to_string())
        }
        other => ExternalProbeError::OuterTlsOrDpi(other.to_string()),
    }
}

/// Layered probe through a user-configured external proxy or WSS relay node:
/// - Applies optional Layer 1 clean-edge IP/port override (and CF clean-edge discovery)
/// - Applies optional Layer 2 outer DPI desync (or bounded cascade on `HttpsProxy` / `WssRelay` / `HttpProxy`)
/// - Verifies inner TLS + L7 target response (including geo/WAF markers and 20 KB body check)
#[allow(clippy::too_many_arguments)]
pub async fn probe_target_via_external_node_layered(
    node: &NodeConfig,
    secrets: &SecretBundle,
    bootstrap_doh: &[(SocketAddr, &str, &str)],
    compat: &LocalCompatProfile,
    target_host: &str,
    target_port: u16,
    l7_spec: &L7ProbeSpec,
    outer_desync_hint: Option<DesyncStrategy>,
    edge_override: Option<SocketAddr>,
    allow_outer_desync_cascade: bool,
    allow_cf_edge_discovery: bool,
    timeout: Duration,
    protector: SharedProtector,
) -> Result<ExternalProbeSuccess, ExternalProbeError> {
    if !node.enabled {
        return Err(ExternalProbeError::OuterUnreachable(
            "node_disabled".to_string(),
        ));
    }
    let started = Instant::now();
    let tls = TlsClientProfile::default();
    let proxy_target = ProxyTarget::Domain {
        host: target_host.to_string(),
        port: target_port,
    };

    match &node.kind {
        NodeKind::Socks5(s5) => {
            let addr = match edge_override.filter(|sa| !is_private_or_lan_ip(sa.ip())) {
                Some(ov) => ov,
                None => resolve_node_ip(&s5.host, s5.port, bootstrap_doh, protector.as_ref())
                    .await
                    .ok_or_else(|| {
                        ExternalProbeError::OuterUnreachable("proxy_dns_failed".to_string())
                    })?,
            };
            let used_edge = edge_override.is_some_and(|ov| ov == addr);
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
            let tcp = socks5_connect(addr, &proxy_target, auth, timeout, protector.as_ref())
                .await
                .map_err(classify_outer_transport_err)?;
            let mut inner_tls = connect_tls_stream(tcp, target_host, &tls, timeout)
                .await
                .map_err(|e| ExternalProbeError::InnerOther(e.to_string()))?;
            let l7 = probe_tls_http_l7(&mut inner_tls, target_host, l7_spec, timeout).await;
            if l7.ok {
                Ok(ExternalProbeSuccess {
                    rtt_ms: started.elapsed().as_millis() as u32,
                    used_relay: false,
                    used_outer_desync: None,
                    used_edge_ip: used_edge.then_some(addr.ip()),
                    used_edge_port: used_edge.then_some(addr.port()),
                    used_cf_edge: false,
                })
            } else {
                Err(classify_inner_l7_err(&l7))
            }
        }
        NodeKind::HttpProxy(hp) => {
            let addr = match edge_override.filter(|sa| !is_private_or_lan_ip(sa.ip())) {
                Some(ov) => ov,
                None => resolve_node_ip(&hp.host, hp.port, bootstrap_doh, protector.as_ref())
                    .await
                    .ok_or_else(|| {
                        ExternalProbeError::OuterUnreachable("proxy_dns_failed".to_string())
                    })?,
            };
            let used_edge = edge_override.is_some_and(|ov| ov == addr);
            let pw = hp
                .password_ref
                .as_ref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose().to_string());
            let make_auth = || match (hp.username.as_deref(), pw.as_deref()) {
                (Some(u), Some(p)) => Some(ProxyAuth {
                    username: u,
                    password: p,
                    allow_plaintext_auth: hp.allow_insecure_plaintext_auth,
                }),
                _ => None,
            };
            let (tcp, used_outer_desync) = match outer_desync_hint {
                Some(strat) => {
                    let s = http_connect_with_compat(
                        addr,
                        &proxy_target,
                        make_auth(),
                        compat,
                        Some(strat),
                        timeout,
                        protector.as_ref(),
                    )
                    .await
                    .map_err(classify_outer_transport_err)?;
                    (s, Some(strat))
                }
                None => {
                    match http_connect(
                        addr,
                        &proxy_target,
                        make_auth(),
                        timeout,
                        protector.as_ref(),
                    )
                    .await
                    {
                        Ok(s) => (s, None),
                        Err(e @ TransportError::Auth(_)) => {
                            return Err(ExternalProbeError::OuterAuth(e.to_string()));
                        }
                        Err(first_err) if allow_outer_desync_cascade => {
                            let strat = DesyncStrategy::RawSplitSni;
                            let s = http_connect_with_compat(
                                addr,
                                &proxy_target,
                                make_auth(),
                                compat,
                                Some(strat),
                                timeout,
                                protector.as_ref(),
                            )
                            .await
                            .map_err(|retry_err| match retry_err {
                                auth_err @ TransportError::Auth(_) => {
                                    ExternalProbeError::OuterAuth(auth_err.to_string())
                                }
                                _ => classify_outer_transport_err(first_err),
                            })?;
                            (s, Some(strat))
                        }
                        Err(e) => return Err(classify_outer_transport_err(e)),
                    }
                }
            };
            let mut inner_tls = connect_tls_stream(tcp, target_host, &tls, timeout)
                .await
                .map_err(|e| ExternalProbeError::InnerOther(e.to_string()))?;
            let l7 = probe_tls_http_l7(&mut inner_tls, target_host, l7_spec, timeout).await;
            if l7.ok {
                Ok(ExternalProbeSuccess {
                    rtt_ms: started.elapsed().as_millis() as u32,
                    used_relay: false,
                    used_outer_desync,
                    used_edge_ip: used_edge.then_some(addr.ip()),
                    used_edge_port: used_edge.then_some(addr.port()),
                    used_cf_edge: false,
                })
            } else {
                Err(classify_inner_l7_err(&l7))
            }
        }
        NodeKind::HttpsProxy(hsp) => {
            let mut candidate_addrs: Vec<(SocketAddr, bool, bool)> = Vec::with_capacity(4);
            if let Some(ov) = edge_override.filter(|sa| !is_private_or_lan_ip(sa.ip())) {
                candidate_addrs.push((ov, true, is_cloudflare_ip(ov.ip())));
            }
            if let Some(resolved) =
                resolve_node_ip(&hsp.host, hsp.port, bootstrap_doh, protector.as_ref()).await
            {
                if candidate_addrs.iter().all(|(sa, _, _)| *sa != resolved) {
                    candidate_addrs.push((resolved, false, false));
                }
            }
            if candidate_addrs.is_empty() {
                return Err(ExternalProbeError::OuterUnreachable(
                    "proxy_dns_failed".to_string(),
                ));
            }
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

            let mut last_outer_err =
                ExternalProbeError::OuterUnreachable("proxy_unreachable".to_string());
            let mut cf_done = false;
            let mut idx = 0usize;
            let cascade_deadline =
                tokio::time::Instant::now() + timeout.max(Duration::from_millis(1200));
            while idx < candidate_addrs.len() && idx < 4 {
                let rem = cascade_deadline.saturating_duration_since(tokio::time::Instant::now());
                if rem.is_zero() {
                    break;
                }
                let step_timeout = timeout.min(rem);
                let (addr, is_edge, is_cf_edge) = candidate_addrs[idx];
                idx += 1;
                let mut tunnel_opt: Option<(Box<dyn AsyncIoStream>, Option<DesyncStrategy>)> = None;

                if let Some(strat) = outer_desync_hint {
                    match https_connect_with_desync(
                        addr,
                        sni,
                        &proxy_target,
                        auth,
                        &outer_tls,
                        compat,
                        strat,
                        step_timeout,
                        protector.as_ref(),
                    )
                    .await
                    {
                        Ok(t) => tunnel_opt = Some((Box::new(t), Some(strat))),
                        Err(e @ TransportError::Auth(_)) => {
                            return Err(ExternalProbeError::OuterAuth(e.to_string()));
                        }
                        Err(e @ TransportError::TlsCert(_)) => {
                            return Err(ExternalProbeError::OuterUnreachable(e.to_string()));
                        }
                        Err(e) => last_outer_err = classify_outer_transport_err(e),
                    }
                } else {
                    match https_connect(
                        addr,
                        sni,
                        &proxy_target,
                        auth,
                        &outer_tls,
                        step_timeout,
                        protector.as_ref(),
                    )
                    .await
                    {
                        Ok(t) => tunnel_opt = Some((Box::new(t), None)),
                        Err(e @ TransportError::Auth(_)) => {
                            return Err(ExternalProbeError::OuterAuth(e.to_string()));
                        }
                        Err(e @ TransportError::TlsCert(_)) => {
                            return Err(ExternalProbeError::OuterUnreachable(e.to_string()));
                        }
                        Err(first_err) => {
                            last_outer_err = classify_outer_transport_err(first_err);
                            if allow_outer_desync_cascade {
                                for &strat in &OUTER_HTTPS_PROXY_DESYNC_CASCADE {
                                    let crem = cascade_deadline
                                        .saturating_duration_since(tokio::time::Instant::now());
                                    if crem.is_zero() {
                                        break;
                                    }
                                    match https_connect_with_desync(
                                        addr,
                                        sni,
                                        &proxy_target,
                                        auth,
                                        &outer_tls,
                                        compat,
                                        strat,
                                        timeout.min(crem),
                                        protector.as_ref(),
                                    )
                                    .await
                                    {
                                        Ok(t) => {
                                            tunnel_opt = Some((Box::new(t), Some(strat)));
                                            break;
                                        }
                                        Err(e @ TransportError::Auth(_)) => {
                                            return Err(ExternalProbeError::OuterAuth(
                                                e.to_string(),
                                            ));
                                        }
                                        Err(e @ TransportError::TlsCert(_)) => {
                                            return Err(ExternalProbeError::OuterUnreachable(
                                                e.to_string(),
                                            ));
                                        }
                                        Err(e) => last_outer_err = classify_outer_transport_err(e),
                                    }
                                }
                            }
                        }
                    }
                }

                if let Some((tunnel, used_desync)) = tunnel_opt {
                    let mut inner_tls = connect_tls_stream(tunnel, target_host, &tls, timeout)
                        .await
                        .map_err(|e| ExternalProbeError::InnerOther(e.to_string()))?;
                    let l7 = probe_tls_http_l7(&mut inner_tls, target_host, l7_spec, timeout).await;
                    if l7.ok {
                        return Ok(ExternalProbeSuccess {
                            rtt_ms: started.elapsed().as_millis() as u32,
                            used_relay: false,
                            used_outer_desync: used_desync,
                            used_edge_ip: is_edge.then_some(addr.ip()),
                            used_edge_port: is_edge.then_some(addr.port()),
                            used_cf_edge: is_cf_edge,
                        });
                    }
                    return Err(classify_inner_l7_err(&l7));
                }

                if idx == candidate_addrs.len()
                    && allow_cf_edge_discovery
                    && !cf_done
                    && is_cloudflare_ip(addr.ip())
                {
                    cf_done = true;
                    let discovered = discover_reachable_cloudflare_edge_with_ref(
                        Some(addr.ip()),
                        &CLOUDFLARE_ALT_HTTPS_PORTS,
                        timeout.min(Duration::from_millis(1200)),
                        protector.as_ref(),
                    )
                    .await;
                    for edge in discovered.into_iter().take(2) {
                        if candidate_addrs.iter().all(|(sa, _, _)| *sa != edge) {
                            candidate_addrs.push((edge, true, true));
                        }
                    }
                }
            }
            Err(last_outer_err)
        }
        NodeKind::WssRelay(wr) => {
            let tok = wr
                .auth_token_ref
                .as_ref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose().to_string());
            let (stream, meta) = connect_wss_tcp_relay_with_options(
                wr,
                target_host,
                target_port,
                tok.as_deref(),
                &tls,
                compat,
                edge_override,
                outer_desync_hint,
                allow_cf_edge_discovery,
                allow_outer_desync_cascade,
                timeout,
                protector.as_ref(),
            )
            .await
            .map_err(classify_outer_transport_err)?;
            let mut inner_tls = connect_tls_stream(stream, target_host, &tls, timeout)
                .await
                .map_err(|e| ExternalProbeError::InnerOther(e.to_string()))?;
            let l7 = probe_tls_http_l7(&mut inner_tls, target_host, l7_spec, timeout).await;
            if l7.ok {
                Ok(ExternalProbeSuccess {
                    rtt_ms: started.elapsed().as_millis() as u32,
                    used_relay: true,
                    used_outer_desync: meta.used_outer_desync,
                    used_edge_ip: meta.used_edge_override.then_some(meta.connected_addr.ip()),
                    used_edge_port: meta
                        .used_edge_override
                        .then_some(meta.connected_addr.port()),
                    used_cf_edge: meta.used_cf_clean_edge,
                })
            } else {
                Err(classify_inner_l7_err(&l7))
            }
        }
        NodeKind::XhttpRelay(xr) => {
            let tok = xr
                .auth_token_ref
                .as_ref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose().to_string());
            let (stream, meta) = connect_xhttp_relay_with_options(
                xr,
                target_host,
                target_port,
                tok.as_deref(),
                &tls,
                compat,
                edge_override,
                outer_desync_hint,
                allow_cf_edge_discovery,
                allow_outer_desync_cascade,
                timeout,
                Arc::clone(&protector),
            )
            .await
            .map_err(classify_outer_transport_err)?;
            let mut inner_tls = connect_tls_stream(stream, target_host, &tls, timeout)
                .await
                .map_err(|e| ExternalProbeError::InnerOther(e.to_string()))?;
            let l7 = probe_tls_http_l7(&mut inner_tls, target_host, l7_spec, timeout).await;
            if l7.ok {
                Ok(ExternalProbeSuccess {
                    rtt_ms: started.elapsed().as_millis() as u32,
                    used_relay: true,
                    used_outer_desync: meta.used_outer_desync,
                    used_edge_ip: meta.used_edge_override.then_some(meta.connected_addr.ip()),
                    used_edge_port: meta
                        .used_edge_override
                        .then_some(meta.connected_addr.port()),
                    used_cf_edge: meta.used_cf_clean_edge,
                })
            } else {
                Err(classify_inner_l7_err(&l7))
            }
        }
        NodeKind::XdriveRelay(xd) => {
            let tok = xd
                .auth_token_ref
                .as_ref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose().to_string());
            let s3_secret = xd
                .s3_secret_key_ref
                .as_ref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose().to_string());
            let (stream, meta) = connect_xdrive_relay_with_secrets(
                xd,
                target_host,
                target_port,
                tok.as_deref(),
                s3_secret.as_deref(),
                &tls,
                compat,
                edge_override,
                outer_desync_hint,
                allow_cf_edge_discovery,
                allow_outer_desync_cascade,
                timeout,
                Arc::clone(&protector),
            )
            .await
            .map_err(classify_outer_transport_err)?;
            let mut inner_tls = connect_tls_stream(stream, target_host, &tls, timeout)
                .await
                .map_err(|e| ExternalProbeError::InnerOther(e.to_string()))?;
            let l7 = probe_tls_http_l7(&mut inner_tls, target_host, l7_spec, timeout).await;
            if l7.ok {
                Ok(ExternalProbeSuccess {
                    rtt_ms: started.elapsed().as_millis() as u32,
                    used_relay: true,
                    used_outer_desync: meta.used_outer_desync,
                    used_edge_ip: meta.used_edge_override.then_some(meta.connected_addr.ip()),
                    used_edge_port: meta
                        .used_edge_override
                        .then_some(meta.connected_addr.port()),
                    used_cf_edge: meta.used_cf_clean_edge,
                })
            } else {
                Err(classify_inner_l7_err(&l7))
            }
        }
        NodeKind::WasmTransport(wt) => {
            let tok = wt
                .auth_token_ref
                .as_ref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose().to_string());
            let (stream, meta) = connect_wasm_transport_with_arc(
                wt,
                target_host,
                target_port,
                tok.as_deref(),
                &tls,
                compat,
                edge_override,
                outer_desync_hint,
                allow_cf_edge_discovery,
                allow_outer_desync_cascade,
                timeout,
                Arc::clone(&protector),
            )
            .await
            .map_err(classify_outer_transport_err)?;
            let mut inner_tls = connect_tls_stream(stream, target_host, &tls, timeout)
                .await
                .map_err(|e| ExternalProbeError::InnerOther(e.to_string()))?;
            let l7 = probe_tls_http_l7(&mut inner_tls, target_host, l7_spec, timeout).await;
            if l7.ok {
                Ok(ExternalProbeSuccess {
                    rtt_ms: started.elapsed().as_millis() as u32,
                    used_relay: true,
                    used_outer_desync: meta.used_outer_desync,
                    used_edge_ip: meta.used_edge_override.then_some(meta.connected_addr.ip()),
                    used_edge_port: meta
                        .used_edge_override
                        .then_some(meta.connected_addr.port()),
                    used_cf_edge: meta.used_cf_clean_edge,
                })
            } else {
                Err(classify_inner_l7_err(&l7))
            }
        }
        NodeKind::ProxyPool(pp) => {
            let tok = pp
                .auth_token_ref
                .as_ref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose().to_string());
            let vless_uuid = pp
                .vless_uuid_ref
                .as_ref()
                .and_then(|r| secrets.get(r))
                .map(|v| v.expose().to_string());
            let pool_cache = ProxyIpPoolCache::default();
            let (stream, meta) = connect_proxy_pool_cached_with_secrets(
                &pool_cache,
                pp,
                target_host,
                target_port,
                tok.as_deref(),
                vless_uuid.as_deref(),
                &tls,
                compat,
                edge_override,
                outer_desync_hint,
                timeout,
                Arc::clone(&protector),
            )
            .await
            .map_err(classify_outer_transport_err)?;
            let mut inner_tls = connect_tls_stream(stream, target_host, &tls, timeout)
                .await
                .map_err(|e| ExternalProbeError::InnerOther(e.to_string()))?;
            let l7 = probe_tls_http_l7(&mut inner_tls, target_host, l7_spec, timeout).await;
            if l7.ok {
                Ok(ExternalProbeSuccess {
                    rtt_ms: started.elapsed().as_millis() as u32,
                    used_relay: true,
                    used_outer_desync: meta.used_outer_desync,
                    used_edge_ip: meta.used_edge_override.then_some(meta.connected_addr.ip()),
                    used_edge_port: meta
                        .used_edge_override
                        .then_some(meta.connected_addr.port()),
                    used_cf_edge: meta.used_cf_clean_edge,
                })
            } else {
                Err(classify_inner_l7_err(&l7))
            }
        }
        NodeKind::DnsTunnel(dt) => {
            let stream = connect_dns_tunnel(
                dt,
                target_host,
                target_port,
                &tls,
                compat,
                timeout,
                Arc::clone(&protector),
            )
            .await
            .map_err(classify_outer_transport_err)?;
            let mut inner_tls = connect_tls_stream(stream, target_host, &tls, timeout)
                .await
                .map_err(|e| ExternalProbeError::InnerOther(e.to_string()))?;
            let l7 = probe_tls_http_l7(&mut inner_tls, target_host, l7_spec, timeout).await;
            if l7.ok {
                Ok(ExternalProbeSuccess {
                    rtt_ms: started.elapsed().as_millis() as u32,
                    used_relay: true,
                    used_outer_desync: None,
                    used_edge_ip: None,
                    used_edge_port: None,
                    used_cf_edge: false,
                })
            } else {
                Err(classify_inner_l7_err(&l7))
            }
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
            let target = ProxyTarget::Domain {
                host: target_host.to_string(),
                port: target_port,
            };
            let stream = crate::hysteria2::connect_hysteria2_tcp(
                h2,
                pw,
                sal,
                &target,
                &tls,
                timeout,
                protector.as_ref(),
            )
            .await
            .map_err(classify_outer_transport_err)?;
            let mut inner_tls = connect_tls_stream(stream, target_host, &tls, timeout)
                .await
                .map_err(|e| ExternalProbeError::InnerOther(e.to_string()))?;
            let l7 = probe_tls_http_l7(&mut inner_tls, target_host, l7_spec, timeout).await;
            if l7.ok {
                Ok(ExternalProbeSuccess {
                    rtt_ms: started.elapsed().as_millis() as u32,
                    used_relay: true,
                    used_outer_desync: None,
                    used_edge_ip: None,
                    used_edge_port: None,
                    used_cf_edge: false,
                })
            } else {
                Err(classify_inner_l7_err(&l7))
            }
        }
        NodeKind::Warp(_) => Err(ExternalProbeError::InnerOther(
            "WARP probe uses dedicated WireGuard/MASQUE health check".to_string(),
        )),
        NodeKind::TurnRelay(_) => Err(ExternalProbeError::InnerOther(
            "TURN probe uses STUN/TURN Allocate check".to_string(),
        )),
        NodeKind::WebRtcSfu(sfu) => {
            let tok = sfu
                .auth_token_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|s| s.expose());
            let stream = crate::webrtc_sfu::connect_webrtc_sfu(
                sfu,
                tok,
                target_host,
                target_port,
                &tls,
                compat,
                timeout,
                protector.as_ref(),
            )
            .await
            .map_err(classify_outer_transport_err)?;
            let mut inner_tls = connect_tls_stream(stream, target_host, &tls, timeout)
                .await
                .map_err(|e| ExternalProbeError::InnerOther(e.to_string()))?;
            let l7 = probe_tls_http_l7(&mut inner_tls, target_host, l7_spec, timeout).await;
            if l7.ok {
                Ok(ExternalProbeSuccess {
                    rtt_ms: started.elapsed().as_millis() as u32,
                    used_relay: true,
                    used_outer_desync: None,
                    used_edge_ip: None,
                    used_edge_port: None,
                    used_cf_edge: false,
                })
            } else {
                Err(classify_inner_l7_err(&l7))
            }
        }
        NodeKind::TrustTunnel(tt) => {
            let pw = tt
                .password_ref
                .as_deref()
                .and_then(|r| secrets.get(r))
                .map(|s| s.expose());
            let target = ProxyTarget::Domain {
                host: target_host.to_string(),
                port: target_port,
            };
            let stream = crate::trusttunnel::connect_trusttunnel(
                tt,
                pw,
                &target,
                &tls,
                timeout,
                protector.as_ref(),
            )
            .await
            .map_err(classify_outer_transport_err)?;
            let mut inner_tls = connect_tls_stream(stream, target_host, &tls, timeout)
                .await
                .map_err(|e| ExternalProbeError::InnerOther(e.to_string()))?;
            let l7 = probe_tls_http_l7(&mut inner_tls, target_host, l7_spec, timeout).await;
            if l7.ok {
                Ok(ExternalProbeSuccess {
                    rtt_ms: started.elapsed().as_millis() as u32,
                    used_relay: true,
                    used_outer_desync: None,
                    used_edge_ip: None,
                    used_edge_port: None,
                    used_cf_edge: false,
                })
            } else {
                Err(classify_inner_l7_err(&l7))
            }
        }
        NodeKind::AnyTls(at) => {
            let pw = secrets
                .get(&at.password_ref)
                .map(|s| s.expose())
                .unwrap_or_default();
            let target = ProxyTarget::Domain {
                host: target_host.to_string(),
                port: target_port,
            };
            let stream = crate::anytls::connect_anytls_tcp(
                at,
                pw,
                &target,
                &tls,
                timeout,
                protector.as_ref(),
            )
            .await
            .map_err(classify_outer_transport_err)?;
            let mut inner_tls = connect_tls_stream(stream, target_host, &tls, timeout)
                .await
                .map_err(|e| ExternalProbeError::InnerOther(e.to_string()))?;
            let l7 = probe_tls_http_l7(&mut inner_tls, target_host, l7_spec, timeout).await;
            if l7.ok {
                Ok(ExternalProbeSuccess {
                    rtt_ms: started.elapsed().as_millis() as u32,
                    used_relay: true,
                    used_outer_desync: None,
                    used_edge_ip: None,
                    used_edge_port: None,
                    used_cf_edge: false,
                })
            } else {
                Err(classify_inner_l7_err(&l7))
            }
        }
        NodeKind::Vless(v) => {
            let uuid_str = secrets
                .get(&v.uuid_ref)
                .map(|s| s.expose())
                .unwrap_or_default();
            let target = ProxyTarget::Domain {
                host: target_host.to_string(),
                port: target_port,
            };
            let (stream, meta) = crate::vless::connect_vless_stream(
                v,
                uuid_str,
                crate::vless::VlessCmd::Tcp,
                &target,
                edge_override,
                compat,
                &tls,
                timeout,
                Arc::clone(&protector),
            )
            .await
            .map_err(classify_outer_transport_err)?;
            let mut inner_tls = connect_tls_stream(stream, target_host, &tls, timeout)
                .await
                .map_err(|e| ExternalProbeError::InnerOther(e.to_string()))?;
            let l7 = probe_tls_http_l7(&mut inner_tls, target_host, l7_spec, timeout).await;
            if l7.ok {
                Ok(ExternalProbeSuccess {
                    rtt_ms: started.elapsed().as_millis() as u32,
                    used_relay: true,
                    used_outer_desync: meta.used_outer_desync,
                    used_edge_ip: meta.used_edge_override.then_some(meta.connected_addr.ip()),
                    used_edge_port: meta
                        .used_edge_override
                        .then_some(meta.connected_addr.port()),
                    used_cf_edge: meta.used_cf_clean_edge,
                })
            } else {
                Err(classify_inner_l7_err(&l7))
            }
        }
        NodeKind::Direct | NodeKind::LocalCompat(_) | NodeKind::WireGuard(_) => Err(
            ExternalProbeError::OuterUnreachable("unsupported_external_probe_kind".to_string()),
        ),
    }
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
    protector: SharedProtector,
) -> Result<(u32, bool), String> {
    probe_target_via_external_node_layered(
        node,
        secrets,
        bootstrap_doh,
        &LocalCompatProfile::default(),
        target_host,
        target_port,
        l7_spec,
        None,
        None,
        false,
        true,
        timeout,
        protector,
    )
    .await
    .map(|ok| (ok.rtt_ms, ok.used_relay))
    .map_err(ExternalProbeError::into_message)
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
    match name.trim().to_ascii_lowercase().as_str() {
        "raw_split" | "raw_split_sni" | "split_sni" => Some(DesyncStrategy::RawSplitSni),
        "raw_multisplit" | "raw_multi_split" => Some(DesyncStrategy::RawMultiSplitSni),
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
        "early_two_hold" => Some(DesyncStrategy::EarlyTwoHold),
        "early_name_hold" => Some(DesyncStrategy::EarlyNameHold),
        "tlsrec_micro_16" => Some(DesyncStrategy::TlsRecMicro16),
        "tlsrec_micro_sni_oob" => Some(DesyncStrategy::TlsRecMicroSniOob),
        "disorder_sni_hold" => Some(DesyncStrategy::DisorderSniHold),
        "fake_ttl_early_name" => Some(DesyncStrategy::FakeTtlEarlyName),
        "early_two_oob" => Some(DesyncStrategy::EarlyTwoOob),
        "tlsrec_micro_8" => Some(DesyncStrategy::TlsRecMicro8),
        "tlsrec_rand_micro" => Some(DesyncStrategy::TlsRecRandMicro),
        "tlsrec_sni_split_hold" => Some(DesyncStrategy::TlsRecSniSplitHold),
        "fake_ttl_micro_sni" => Some(DesyncStrategy::FakeTtlMicroSni),
        "stms_tiny_split" => Some(DesyncStrategy::StmsTinySplit),
        "disorder_early_two_oob" => Some(DesyncStrategy::DisorderEarlyTwoOob),
        "http_host_micro_split" => Some(DesyncStrategy::HttpHostMicroSplit),
        "split" => Some(DesyncStrategy::MultiSplitSniTlsRec),
        "raw_oob" => Some(DesyncStrategy::RawOobSni),
        "raw_disorder" => Some(DesyncStrategy::RawDisorderSni),
        "disorder" => Some(DesyncStrategy::DisorderTlsRec),
        "oob" => Some(DesyncStrategy::OobTlsRec),
        "disoob" | "dis_oob" => Some(DesyncStrategy::DisOobTlsRec),
        "oob_pos1" => Some(DesyncStrategy::OobPos1),
        "fake_ttl_tlsrec" | "geneva_composite" => Some(DesyncStrategy::FakeTtlTlsRec),
        "fake_ttl_oob" => Some(DesyncStrategy::FakeTtlOob),
        "hybrid_tlsrec_oob" => Some(DesyncStrategy::HybridTlsRecOob),
        "hybrid_mss_oob" => Some(DesyncStrategy::HybridMssOob),
        "hybrid_disorder_tlsrec" => Some(DesyncStrategy::HybridDisorderMultiTlsRec),
        "oob_multisplit" => Some(DesyncStrategy::OobMultiSplit),
        "ttl2_disorder_mss" => Some(DesyncStrategy::Ttl2DisorderMss),
        "ttl3_disorder_oob" => Some(DesyncStrategy::Ttl3DisorderOob),
        "tlsrec_ver_fuzz" => Some(DesyncStrategy::TlsRecVerFuzzSni),
        "sni_micro_ladder" | "sni_padding_split" => Some(DesyncStrategy::SniMicroLadder),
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
            assert_eq!(
                denied.root_cause,
                if code == 429 {
                    BlockRootCause::ServiceRateLimited
                } else {
                    BlockRootCause::ServiceAccessDenied
                }
            );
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
        assert_eq!(err_out.root_cause, BlockRootCause::ServiceAccessDenied);
    }

    #[test]
    fn weak_evidence_cannot_prove_interference() {
        let mut spec = L7ProbeSpec {
            http_path: "/".into(),
            ok_http_statuses: vec![200, 302],
            geo_block_markers: vec![],
            check_geo_block: true,
            check_body_20kb: false,
        };
        for path in ["/geology", "/unblock", "/faq?q=blocked"] {
            let raw = format!("HTTP/1.1 302 Found\r\nLocation: {path}\r\n\r\n");
            assert!(classify_l7_http_response(raw.as_bytes(), "test.example", &spec, true).ok);
        }
        let denied = classify_l7_http_response(
            b"HTTP/1.1 403 Forbidden\r\n\r\n",
            "test.example",
            &spec,
            true,
        );
        assert!(!denied.ok);
        assert_ne!(denied.root_cause, BlockRootCause::ServiceGeoBlocked);
        spec.check_body_20kb = true;
        for code in [429, 503] {
            let raw = format!(
                "HTTP/1.1 {code} Busy\r\nReTrY-AfTeR: 120\r\nContent-Length: 30000\r\n\r\nabc"
            );
            let out = classify_l7_http_response(raw.as_bytes(), "test.example", &spec, true);
            assert!(!out.ok && !out.stalled_16k);
            assert_eq!(out.retry_after.as_deref(), Some("120"));
            assert_eq!(
                out.root_cause,
                if code == 429 {
                    BlockRootCause::ServiceRateLimited
                } else {
                    BlockRootCause::ServiceOutage
                }
            );
        }
        for raw in [
            "HTTP/1.1 20",
            "HTTP/1.1 200 OK\r\nContent-Length: 30000\r\n\r\nabc",
        ] {
            let out = classify_l7_http_response(raw.as_bytes(), "test.example", &spec, true);
            assert!(!out.ok && !out.stalled_16k);
            assert_ne!(out.root_cause, BlockRootCause::PathDpi16kThrottle);
        }
    }

    #[test]
    fn redirects_and_external_errors_preserve_auth_and_server_limits() {
        let spec = L7ProbeSpec {
            http_path: "/".into(),
            ok_http_statuses: vec![200, 302],
            geo_block_markers: vec![],
            check_geo_block: true,
            check_body_20kb: false,
        };
        let nested_geo =
            b"HTTP/1.1 302 Found\r\nLocation: https://service.example/ru/unavailable\r\n\r\n";
        assert_eq!(
            classify_l7_http_response(nested_geo, "service.example", &spec, true).root_cause,
            BlockRootCause::ServiceGeoBlocked
        );
        let isp_host = b"HTTP/1.1 302 Found\r\nLocation: http://warning.isp.example/\r\n\r\n";
        let isp_out = classify_l7_http_response(isp_host, "service.example", &spec, true);
        assert!(isp_out.http_dpi_redirect);
        assert_eq!(isp_out.root_cause, BlockRootCause::PathDpiTls);

        let same_host_login =
            b"HTTP/1.1 302 Found\r\nLocation: https://service.example/accounts/login\r\n\r\n";
        assert!(classify_l7_http_response(same_host_login, "service.example", &spec, true).ok);

        assert_eq!(
            classify_outer_transport_err(TransportError::Auth("HTTP proxy auth error: 407".into())),
            ExternalProbeError::OuterAuth("HTTP proxy auth error: 407".into())
        );

        let rate_out = classify_l7_http_response(
            b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 120\r\n\r\n",
            "api.example",
            &spec,
            true,
        );
        assert_eq!(
            classify_inner_l7_err(&rate_out),
            ExternalProbeError::InnerServiceResponse {
                http_status: Some(429),
                retry_after: Some("120".into()),
                root_cause: BlockRootCause::ServiceRateLimited,
                detail: "HTTP 429".into(),
            }
        );
        let auth_out = classify_l7_http_response(
            b"HTTP/1.1 401 Unauthorized\r\n\r\n",
            "api.example",
            &L7ProbeSpec {
                ok_http_statuses: vec![200],
                ..spec.clone()
            },
            true,
        );
        assert!(matches!(
            classify_inner_l7_err(&auth_out),
            ExternalProbeError::InnerServiceResponse {
                http_status: Some(401),
                root_cause: BlockRootCause::ServiceAccessDenied,
                ..
            }
        ));
        let outage_out = classify_l7_http_response(
            b"HTTP/1.1 503 Service Unavailable\r\n\r\n",
            "api.example",
            &spec,
            true,
        );
        assert!(matches!(
            classify_inner_l7_err(&outage_out),
            ExternalProbeError::InnerServiceResponse {
                http_status: Some(503),
                root_cause: BlockRootCause::ServiceOutage,
                ..
            }
        ));
    }

    #[test]
    fn regression_parse_desync_strategy_name_accepts_aliases() {
        assert_eq!(
            parse_desync_strategy_name("raw_multi_split"),
            Some(DesyncStrategy::RawMultiSplitSni)
        );
        assert_eq!(
            parse_desync_strategy_name("raw_multisplit"),
            Some(DesyncStrategy::RawMultiSplitSni)
        );
        assert_eq!(
            parse_desync_strategy_name("disoob"),
            Some(DesyncStrategy::DisOobTlsRec)
        );
        assert_eq!(
            parse_desync_strategy_name("dis_oob"),
            Some(DesyncStrategy::DisOobTlsRec)
        );
    }
}
