use crate::dns::{build_dns_query, extract_dns_answers, resolve_dns_doh};
use crate::error::TransportError;
use crate::local_compat::{
    strategy_name, strategy_tcp_mss, strategy_tcp_window_clamp, strategy_to_desync_mode,
    DesyncFirstWriteStream, DesyncStrategy, WAVE1_STRATEGIES, WAVE2_STRATEGIES,
};
use crate::socket::{
    bind_udp_protected, connect_tcp_protected, connect_tcp_protected_with_opts, SharedProtector,
    SocketProtector,
};
use crate::telegram_ws::{
    build_ws_relay_request_path, cloudflare_relay_edge_fallbacks, is_telegram_dc_ip,
    parse_telegram_ws_relay_url, probe_cf_proxy_for_dc, probe_telegram_ws_upgrade,
    probe_telegram_ws_upgrade_with_path, TELEGRAM_WS_PRIMARY_GATEWAY_IP,
};
use crate::tls::{connect_tls_stream, TlsClientProfile};
use bootfi_model::{
    is_private_or_lan_ip, AvailabilityDiagMode, AvailabilityDiagReport, AvailabilityDiagRequest,
    AvailabilityDiagSummary, DiagProgressEvent, LocalCompatProfile, ServiceCheckStatus,
    ServiceTargetReport, StrategyProbeResult, TcpDesyncMode,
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

const MAX_PARALLEL_PROBES: usize = 36;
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

const DOH_ENDPOINTS: &[DohEndpoint] = &[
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

#[derive(Clone)]
struct WorkingDoh {
    addr: SocketAddr,
    host: &'static str,
    path: &'static str,
    label: &'static str,
    rtt_ms: u32,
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

/// Builds a 1200-byte RFC 9000 QUIC v1 Initial UDP datagram for QUIC reachability probing.
pub fn build_minimal_quic_initial() -> Vec<u8> {
    let mut pkt = vec![0u8; 1200];
    pkt[0] = 0xc3; // Long Header Initial
    pkt[1..5].copy_from_slice(&[0x00, 0x00, 0x00, 0x01]); // QUIC v1
    pkt[5] = 0x08; // DCID len = 8
    pkt[6..14].copy_from_slice(b"BOOTFIQ1");
    pkt[14] = 0x00; // SCID len = 0
    pkt[15] = 0x00; // Token len = 0
    pkt[16] = 0x44; // 2-byte varint length (~1180 bytes)
    pkt[17] = 0x9c;
    pkt[18] = 0x01; // Packet number
    pkt
}

/// Probes whether a UDP endpoint responds to an Initial QUIC datagram (detects QUIC/UDP 443 drop).
async fn probe_quic_443(
    ip: IpAddr,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> (bool, Option<u32>) {
    let bind_ip = if ip.is_ipv4() {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
    };
    let Ok(sock) = bind_udp_protected(SocketAddr::new(bind_ip, 0), protector) else {
        return (false, None);
    };
    let pkt = build_minimal_quic_initial();
    let started = Instant::now();
    if sock.send_to(&pkt, SocketAddr::new(ip, 443)).await.is_err() {
        return (false, None);
    }
    let mut buf = [0u8; 2048];
    match tokio::time::timeout(timeout, sock.recv_from(&mut buf)).await {
        Ok(Ok((n, _))) if n > 0 => (true, Some(started.elapsed().as_millis() as u32)),
        _ => (false, None),
    }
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
    if tokio::time::timeout(timeout, tcp.write_all(req.as_bytes()))
        .await
        .is_err()
    {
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
    let req = format!(
        "GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
    );
    if tokio::time::timeout(timeout, tls.write_all(req.as_bytes()))
        .await
        .is_err()
    {
        return (false, 0);
    }
    let _ = tls.flush().await;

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

async fn probe_doh_endpoint(
    ep: DohEndpoint,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Option<WorkingDoh> {
    let query = build_dns_query(0x5a01, "example.com", 1).ok()?;
    let tls = TlsClientProfile::default();
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ep.ip)), 443);
    let started = Instant::now();
    let resp = resolve_dns_doh(addr, ep.host, ep.path, &query, &tls, timeout, protector)
        .await
        .ok()?;
    let (ips, _) = extract_dns_answers(&resp)?;
    if ips.is_empty() {
        return None;
    }
    Some(WorkingDoh {
        addr,
        host: ep.host,
        path: ep.path,
        label: ep.label,
        rtt_ms: started.elapsed().as_millis() as u32,
    })
}

async fn resolve_via_doh_ips(
    host: &str,
    doh_list: &[WorkingDoh],
    dns_timeout: Duration,
    protector: &dyn SocketProtector,
) -> (Vec<IpAddr>, Option<u32>) {
    let started = Instant::now();
    let tls = TlsClientProfile::default();
    let mut out = Vec::with_capacity(4);
    for doh in doh_list.iter().take(2) {
        for qtype in [1u16, 28u16] {
            if let Ok(query) = build_dns_query(0x6b21, host, qtype) {
                if let Ok(resp) = resolve_dns_doh(
                    doh.addr,
                    doh.host,
                    doh.path,
                    &query,
                    &tls,
                    dns_timeout,
                    protector,
                )
                .await
                {
                    if let Some((ips, _)) = extract_dns_answers(&resp) {
                        for ip in ips {
                            if !is_private_or_lan_ip(ip) && !out.contains(&ip) {
                                out.push(ip);
                            }
                        }
                    }
                }
            }
        }
        if !out.is_empty() {
            return (out, Some(started.elapsed().as_millis() as u32));
        }
    }
    (out, None)
}

/// Resolves a domain using protected DoH FIRST (never blocking on Android TUN bionic DNS),
/// falling back to `tokio::net::lookup_host` only when `doh_list` is empty.
async fn resolve_target_ip(
    host: &str,
    port: u16,
    doh_list: &[WorkingDoh],
    dns_timeout: Duration,
    protector: &dyn SocketProtector,
) -> (Option<IpAddr>, Option<u32>, bool) {
    let started = Instant::now();
    if !doh_list.is_empty() {
        let (ips, ms) = resolve_via_doh_ips(host, doh_list, dns_timeout, protector).await;
        if let Some(ip) = ips
            .iter()
            .find(|i| i.is_ipv4())
            .or_else(|| ips.first())
            .copied()
        {
            return (Some(ip), ms, false);
        }
    }

    let sys_res = tokio::time::timeout(dns_timeout, tokio::net::lookup_host((host, port))).await;
    let mut hijacked = false;
    if let Ok(Ok(addrs)) = sys_res {
        let mut v4 = None;
        let mut v6 = None;
        for sa in addrs {
            if is_private_or_lan_ip(sa.ip()) {
                hijacked = true;
                continue;
            }
            if sa.is_ipv4() && v4.is_none() {
                v4 = Some(sa.ip());
            } else if sa.is_ipv6() && v6.is_none() {
                v6 = Some(sa.ip());
            }
        }
        if let Some(ip) = v4.or(v6) {
            return (
                Some(ip),
                Some(started.elapsed().as_millis() as u32),
                hijacked,
            );
        }
    }

    (None, None, hijacked)
}

async fn probe_base_host(
    host: &str,
    doh_list: &[WorkingDoh],
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> bool {
    let (ip_opt, _, _) = resolve_target_ip(host, 443, doh_list, timeout, protector).await;
    let Some(ip) = ip_opt else {
        return false;
    };
    let Ok(tcp) = connect_tcp_protected(SocketAddr::new(ip, 443), timeout, protector, true).await
    else {
        return false;
    };
    connect_tls_stream(tcp, host, &TlsClientProfile::default(), timeout)
        .await
        .is_ok()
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
    ws_request_path: Option<String>,
    ws_target_hdr: Option<String>,
    timeout: Duration,
    sem: Arc<Semaphore>,
    protector: SharedProtector,
) -> StrategyProbeResult {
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
            return StrategyProbeResult {
                strategy: sname,
                ok: false,
                tls_rtt_ms: None,
                body_ok: None,
                error: Some(e.to_string()),
            };
        }
    };
    let tls_profile = TlsClientProfile {
        alpn_http11: do_ws_upgrade,
        ..TlsClientProfile::default()
    };
    let wrapped = DesyncFirstWriteStream::with_strategy(tcp, compat, strategy);
    match connect_tls_stream(wrapped, &host, &tls_profile, timeout).await {
        Ok(mut tls) => {
            let tls_ms = started.elapsed().as_millis() as u32;
            let body_ok = if do_body_probe {
                let (ok, _) =
                    probe_tls_body_20kb(&mut tls, &host, Duration::from_millis(2200)).await;
                Some(ok)
            } else {
                None
            };
            let mut ws_ok = true;
            let mut err_msg = if body_ok == Some(false) {
                Some("16-20 KB body stalled".to_string())
            } else {
                None
            };
            if do_ws_upgrade {
                let path = ws_request_path.as_deref().unwrap_or("/apiws");
                if let Err(e) = probe_telegram_ws_upgrade_with_path(
                    &mut tls,
                    &host,
                    path,
                    ws_target_hdr.as_deref(),
                    timeout,
                )
                .await
                {
                    ws_ok = false;
                    err_msg = Some(format!("WS upgrade failed ({e})"));
                }
            }
            let full_ok = body_ok.unwrap_or(true) && ws_ok;
            StrategyProbeResult {
                strategy: sname,
                ok: full_ok,
                tls_rtt_ms: Some(tls_ms),
                body_ok,
                error: if full_ok { None } else { err_msg },
            }
        }
        Err(e) => StrategyProbeResult {
            strategy: sname,
            ok: false,
            tls_rtt_ms: None,
            body_ok: None,
            error: Some(e.to_string()),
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
        "disoob" => 25,
        "disorder" => 26,
        "oob" => 27,
        _ => 99,
    }
}

fn pick_best_from_results(results: &[StrategyProbeResult]) -> Option<String> {
    results
        .iter()
        .filter(|r| r.ok)
        .min_by_key(|r| {
            (
                r.tls_rtt_ms.unwrap_or(u32::MAX),
                strategy_order_rank(&r.strategy),
            )
        })
        .map(|r| r.strategy.clone())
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
    spec: &TargetSpec,
    doh_list: &[WorkingDoh],
    compat: &LocalCompatProfile,
    sem: &Arc<Semaphore>,
    protector: SharedProtector,
) -> Vec<(IpAddr, String)> {
    let dc_id: u8 = if spec.id.contains('4') { 4 } else { 2 };
    let primary_host = spec.host.to_string();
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
            protector.as_ref(),
        );
        let doh_fut2 = resolve_via_doh_ips(
            &alt_host,
            doh_list,
            Duration::from_millis(1200),
            protector.as_ref(),
        );
        let doh_fut3 = resolve_via_doh_ips(
            &planet_host,
            doh_list,
            Duration::from_millis(1200),
            protector.as_ref(),
        );
        let doh_fut4 = resolve_via_doh_ips(
            "web.telegram.org",
            doh_list,
            Duration::from_millis(1200),
            protector.as_ref(),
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
        for &port in ports {
            let prot = Arc::clone(&protector);
            let sem_c = Arc::clone(sem);
            set.spawn(async move {
                let _permit = sem_c.acquire().await.ok();
                let started = Instant::now();
                let ok = connect_tcp_protected(
                    SocketAddr::new(ip, port),
                    Duration::from_millis(1900),
                    prot.as_ref(),
                    true,
                )
                .await
                .is_ok();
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
    ws_endpoints: Vec<(IpAddr, String)>,
    needs_desync: bool,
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
        });
    }
}

fn emit_target_progress(
    sink: &Option<DiagProgressSink>,
    stage: &str,
    progress_pct: u8,
    started: Instant,
    spec: TargetSpec,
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
            category: Some(spec.category.to_string()),
            target_id: Some(spec.id.to_string()),
            target_label: Some(spec.label.to_string()),
            status: Some(status.to_string()),
            strategy: report.best_desync.clone(),
            rtt_ms: best_rtt,
            detail: report.detail.clone(),
        });
    }
}

#[allow(clippy::too_many_arguments)]
async fn probe_telegram_ws_relay_direct(
    spec: TargetSpec,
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
        relay_ips.push(ip);
    } else {
        if !doh_list.is_empty() {
            let (doh_ips, ms) =
                resolve_via_doh_ips(&relay.host, doh_list, dns_timeout, protector.as_ref()).await;
            dns_ms = ms;
            for ip in doh_ips {
                if !relay_ips.contains(&ip) {
                    relay_ips.push(ip);
                }
            }
        }
        if relay_ips.is_empty() {
            let (sys_ip, ms, _) = resolve_target_ip(
                &relay.host,
                relay.port,
                doh_list,
                dns_timeout,
                protector.as_ref(),
            )
            .await;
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

    let relay_path = build_ws_relay_request_path(&relay.base_path, spec.host);
    let tls_profile = TlsClientProfile {
        alpn_http11: true,
        ..TlsClientProfile::default()
    };
    let mut tcp_reachable_ips: Vec<(IpAddr, u32)> = Vec::new();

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
                if probe_telegram_ws_upgrade_with_path(
                    &mut tls,
                    &relay.host,
                    &relay_path,
                    Some(spec.host),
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
                            http_status: None,
                            http_dpi_redirect: false,
                            body_probe_kb: None,
                            quic_ok: None,
                            quic_rtt_ms: None,
                            best_desync: Some("ws_relay".to_string()),
                            strategies: Vec::new(),
                            detail: Some(format!("WS Relay 101 OK ({})", relay.host)),
                        },
                        resolved_ip: Some(ip),
                        ws_endpoints: vec![(ip, relay.host)],
                        needs_desync: false,
                        port_override: Some(relay.port),
                        ws_request_path: Some(relay_path),
                        ws_target_hdr: Some(spec.host.to_string()),
                    });
                }
            }
            continue;
        }

        // Plain ws:// relay (e.g. port 80) + HTTP Host split fallback
        let mut plain = tcp;
        if probe_telegram_ws_upgrade_with_path(
            &mut plain,
            &relay.host,
            &relay_path,
            Some(spec.host),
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
                    http_status: None,
                    http_dpi_redirect: false,
                    body_probe_kb: None,
                    quic_ok: None,
                    quic_rtt_ms: None,
                    best_desync: Some("ws_relay_http".to_string()),
                    strategies: Vec::new(),
                    detail: Some(format!(
                        "Plain WS Relay 101 OK ({}:{})",
                        relay.host, relay.port
                    )),
                },
                resolved_ip: Some(ip),
                ws_endpoints: vec![(ip, relay.host)],
                needs_desync: false,
                port_override: Some(relay.port),
                ws_request_path: Some(relay_path),
                ws_target_hdr: Some(spec.host.to_string()),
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
            if probe_telegram_ws_upgrade_with_path(
                &mut wrapped,
                &relay.host,
                &relay_path,
                Some(spec.host),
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
                        http_status: None,
                        http_dpi_redirect: false,
                        body_probe_kb: None,
                        quic_ok: None,
                        quic_rtt_ms: None,
                        best_desync: Some("ws_relay_http".to_string()),
                        strategies: Vec::new(),
                        detail: Some(format!(
                            "Split HTTP WS Relay 101 OK ({}:{})",
                            relay.host, relay.port
                        )),
                    },
                    resolved_ip: Some(ip),
                    ws_endpoints: vec![(ip, relay.host)],
                    needs_desync: false,
                    port_override: Some(relay.port),
                    ws_request_path: Some(relay_path),
                    ws_target_hdr: Some(spec.host.to_string()),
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
                http_status: None,
                http_dpi_redirect: false,
                body_probe_kb: None,
                quic_ok: None,
                quic_rtt_ms: None,
                best_desync: None,
                strategies: Vec::new(),
                detail: Some(format!("WS Relay TLS DPI on {}", relay.host)),
            },
            resolved_ip: Some(first_ip),
            ws_endpoints: ws_eps,
            needs_desync: true,
            port_override: Some(relay.port),
            ws_request_path: Some(relay_path),
            ws_target_hdr: Some(spec.host.to_string()),
        });
    }
    None
}

async fn probe_telegram_cf_proxy_direct(
    spec: TargetSpec,
    compat: &LocalCompatProfile,
    timeout: Duration,
    protector: &dyn SocketProtector,
) -> Option<DirectStageOutcome> {
    if !compat.telegram_cf_proxy_enabled {
        return None;
    }
    let dc_id: u8 = if spec.id.contains('4') { 4 } else { 2 };
    let tls_profile = TlsClientProfile {
        classical_curves_only: true,
        alpn_http11: true,
        ..TlsClientProfile::default()
    };
    let hit = probe_cf_proxy_for_dc(dc_id, compat, &tls_profile, timeout, protector).await?;
    let strat_label = if hit.use_tls {
        match hit.strategy {
            Some(s) => format!("cf_ws443+{}", strategy_name(s)),
            None => "cf_ws443".to_string(),
        }
    } else {
        match hit.strategy {
            Some(s) => format!("cf_ws80+{}", strategy_name(s)),
            None => "cf_ws80".to_string(),
        }
    };
    let transport_tag = if hit.use_tls { "WSS/443" } else { "WS/80" };
    Some(DirectStageOutcome {
        report: ServiceTargetReport {
            id: spec.id.to_string(),
            category: spec.category.to_string(),
            label: spec.label.to_string(),
            host: hit.host.clone(),
            port: if hit.use_tls { 443 } else { 80 },
            status: ServiceCheckStatus::OkWithDesync,
            resolved_ip: Some(hit.edge_ip.to_string()),
            dns_ms: None,
            dns_hijacked: false,
            tcp_ok: true,
            tcp_rtt_ms: Some(hit.rtt_ms),
            tls_ok: if hit.use_tls { Some(true) } else { None },
            tls_rtt_ms: Some(hit.rtt_ms),
            http_status: None,
            http_dpi_redirect: false,
            body_probe_kb: None,
            quic_ok: None,
            quic_rtt_ms: None,
            best_desync: Some(strat_label),
            strategies: Vec::new(),
            detail: Some(format!(
                "CF Proxy {} 101 OK ({} @ {})",
                transport_tag, hit.domain, hit.edge_ip
            )),
        },
        resolved_ip: Some(hit.edge_ip),
        ws_endpoints: Vec::new(),
        needs_desync: false,
        port_override: Some(if hit.use_tls { 443 } else { 80 }),
        ws_request_path: None,
        ws_target_hdr: None,
    })
}

#[allow(clippy::too_many_arguments)]
async fn probe_target_direct_stage(
    spec: TargetSpec,
    mode: AvailabilityDiagMode,
    base_internet_ok: bool,
    doh_list: Vec<WorkingDoh>,
    compat: LocalCompatProfile,
    sem: Arc<Semaphore>,
    protector: SharedProtector,
) -> DirectStageOutcome {
    let dns_timeout = Duration::from_millis(if mode == AvailabilityDiagMode::Quick {
        1000
    } else {
        1200
    });
    let tcp_timeout = Duration::from_millis(if mode == AvailabilityDiagMode::Quick {
        1400
    } else {
        1600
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
                        spec,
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
                if let Some(cf_outcome) =
                    probe_telegram_cf_proxy_direct(spec, &compat, tls_timeout, protector.as_ref())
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
                            id: spec.id.to_string(),
                            category: spec.category.to_string(),
                            label: spec.label.to_string(),
                            host: spec.host.to_string(),
                            port: alt_port,
                            status: ServiceCheckStatus::OkWithDesync,
                            resolved_ip: Some(alt_ip.to_string()),
                            dns_ms: None,
                            dns_hijacked: false,
                            tcp_ok: true,
                            tcp_rtt_ms: Some(alt_rtt),
                            tls_ok: None,
                            tls_rtt_ms: None,
                            http_status: None,
                            http_dpi_redirect: false,
                            body_probe_kb: None,
                            quic_ok: None,
                            quic_rtt_ms: None,
                            best_desync: Some(strat),
                            strategies: Vec::new(),
                            detail: Some(format!(
                                "TCP 443 blocked; Telegram MTProto port {alt_port} reachable ({alt_ip})"
                            )),
                        },
                        resolved_ip: Some(alt_ip),
                        ws_endpoints,
                        needs_desync: false,
                        port_override: Some(alt_port),
                        ws_request_path: None,
                        ws_target_hdr: None,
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
                    id: spec.id.to_string(),
                    category: spec.category.to_string(),
                    label: spec.label.to_string(),
                    host: spec.host.to_string(),
                    port: spec.port,
                    status,
                    resolved_ip: ip_str,
                    dns_ms: None,
                    dns_hijacked: false,
                    tcp_ok: false,
                    tcp_rtt_ms: None,
                    tls_ok: Some(false),
                    tls_rtt_ms: None,
                    http_status: None,
                    http_dpi_redirect: false,
                    body_probe_kb: None,
                    quic_ok: None,
                    quic_rtt_ms: None,
                    best_desync: None,
                    strategies: Vec::new(),
                    detail: Some(
                        "Carrier IP-blocked all Telegram DC subnets (443/5222/80) — set Telegram WS Relay (CF Worker) or external node"
                            .to_string(),
                    ),
                },
                resolved_ip: None,
                ws_endpoints,
                needs_desync: false,
                port_override: None,
                ws_request_path: None,
                ws_target_hdr: None,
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
                        if let Err(e) =
                            probe_telegram_ws_upgrade(&mut tls, test_host, tls_timeout).await
                        {
                            direct_err = Some(format!("WS upgrade failed ({e})"));
                        } else {
                            return DirectStageOutcome {
                                report: ServiceTargetReport {
                                    id: spec.id.to_string(),
                                    category: spec.category.to_string(),
                                    label: spec.label.to_string(),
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
                                    http_status: None,
                                    http_dpi_redirect: false,
                                    body_probe_kb: None,
                                    quic_ok: None,
                                    quic_rtt_ms: None,
                                    best_desync: None,
                                    strategies: Vec::new(),
                                    detail: Some("WS 101 Switching Protocols OK".to_string()),
                                },
                                resolved_ip: Some(*test_ip),
                                ws_endpoints,
                                needs_desync: false,
                                port_override: None,
                                ws_request_path: None,
                                ws_target_hdr: None,
                            };
                        }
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
                id: spec.id.to_string(),
                category: spec.category.to_string(),
                label: spec.label.to_string(),
                host: spec.host.to_string(),
                port: spec.port,
                status: ServiceCheckStatus::DpiTlsBlock,
                resolved_ip: ip_str,
                dns_ms: None,
                dns_hijacked: false,
                tcp_ok,
                tcp_rtt_ms,
                tls_ok: Some(false),
                tls_rtt_ms: None,
                http_status: None,
                http_dpi_redirect: false,
                body_probe_kb: None,
                quic_ok: None,
                quic_rtt_ms: None,
                best_desync: None,
                strategies: Vec::new(),
                detail: direct_err,
            },
            resolved_ip: primary_ip,
            ws_endpoints,
            needs_desync: true,
            port_override: None,
            ws_request_path: None,
            ws_target_hdr: None,
        };
    }

    let (resolved_ip, dns_ms, dns_hijacked) = if let Some(octets) = spec.fixed_ip {
        (Some(IpAddr::V4(Ipv4Addr::from(octets))), None, false)
    } else {
        resolve_target_ip(
            spec.host,
            spec.port,
            &doh_list,
            dns_timeout,
            protector.as_ref(),
        )
        .await
    };

    let Some(ip) = resolved_ip else {
        let status = if !base_internet_ok && doh_list.is_empty() {
            ServiceCheckStatus::NetworkOffline
        } else {
            ServiceCheckStatus::DnsBlocked
        };
        return DirectStageOutcome {
            report: ServiceTargetReport {
                id: spec.id.to_string(),
                category: spec.category.to_string(),
                label: spec.label.to_string(),
                host: spec.host.to_string(),
                port: spec.port,
                status,
                resolved_ip: None,
                dns_ms,
                dns_hijacked,
                tcp_ok: false,
                tcp_rtt_ms: None,
                tls_ok: if spec.is_tls { Some(false) } else { None },
                tls_rtt_ms: None,
                http_status: None,
                http_dpi_redirect: false,
                body_probe_kb: None,
                quic_ok: None,
                quic_rtt_ms: None,
                best_desync: None,
                strategies: Vec::new(),
                detail: Some(if dns_hijacked {
                    "DNS returned private/hijacked IP".to_string()
                } else {
                    "DNS lookup failed or timed out".to_string()
                }),
            },
            resolved_ip: None,
            ws_endpoints: Vec::new(),
            needs_desync: false,
            port_override: None,
            ws_request_path: None,
            ws_target_hdr: None,
        };
    };

    let ip_str = ip.to_string();
    let is_full = mode == AvailabilityDiagMode::Full;

    let permit = sem.acquire().await.ok();
    let tcp_started = Instant::now();
    let tcp_res = connect_tcp_protected(
        SocketAddr::new(ip, spec.port),
        tcp_timeout,
        protector.as_ref(),
        true,
    )
    .await;
    drop(permit);

    let (tcp_stream, tcp_rtt_ms) = match tcp_res {
        Ok(s) => (s, Some(tcp_started.elapsed().as_millis() as u32)),
        Err(e) => {
            let status = if base_internet_ok {
                ServiceCheckStatus::IpTcpBlocked
            } else {
                ServiceCheckStatus::NetworkOffline
            };
            return DirectStageOutcome {
                report: ServiceTargetReport {
                    id: spec.id.to_string(),
                    category: spec.category.to_string(),
                    label: spec.label.to_string(),
                    host: spec.host.to_string(),
                    port: spec.port,
                    status,
                    resolved_ip: Some(ip_str),
                    dns_ms,
                    dns_hijacked,
                    tcp_ok: false,
                    tcp_rtt_ms: None,
                    tls_ok: if spec.is_tls { Some(false) } else { None },
                    tls_rtt_ms: None,
                    http_status: None,
                    http_dpi_redirect: false,
                    body_probe_kb: None,
                    quic_ok: None,
                    quic_rtt_ms: None,
                    best_desync: None,
                    strategies: Vec::new(),
                    detail: Some(format!("TCP port {} unreachable ({e})", spec.port)),
                },
                resolved_ip: None,
                ws_endpoints: Vec::new(),
                needs_desync: false,
                port_override: None,
                ws_request_path: None,
                ws_target_hdr: None,
            };
        }
    };

    if !spec.is_tls {
        return DirectStageOutcome {
            report: ServiceTargetReport {
                id: spec.id.to_string(),
                category: spec.category.to_string(),
                label: spec.label.to_string(),
                host: spec.host.to_string(),
                port: spec.port,
                status: ServiceCheckStatus::OkDirect,
                resolved_ip: Some(ip_str),
                dns_ms,
                dns_hijacked,
                tcp_ok: true,
                tcp_rtt_ms,
                tls_ok: None,
                tls_rtt_ms: None,
                http_status: None,
                http_dpi_redirect: false,
                body_probe_kb: None,
                quic_ok: None,
                quic_rtt_ms: None,
                best_desync: None,
                strategies: Vec::new(),
                detail: Some("TCP SYN-ACK OK".to_string()),
            },
            resolved_ip: Some(ip),
            ws_endpoints: Vec::new(),
            needs_desync: false,
            port_override: None,
            ws_request_path: None,
            ws_target_hdr: None,
        };
    }

    let http_fut = async {
        if is_full && spec.check_http80 {
            probe_http80(
                ip,
                spec.host,
                Duration::from_millis(1000),
                protector.as_ref(),
            )
            .await
        } else {
            (None, false)
        }
    };
    let quic_fut = async {
        if is_full && spec.check_quic {
            let (ok, ms) =
                probe_quic_443(ip, Duration::from_millis(1000), protector.as_ref()).await;
            (Some(ok), ms)
        } else {
            (None, None)
        }
    };

    let tls_profile = TlsClientProfile::default();
    let tls_started = Instant::now();
    let tls_fut = connect_tls_stream(tcp_stream, spec.host, &tls_profile, tls_timeout);
    let ((http_status, http_dpi_redirect), (quic_ok, quic_rtt_ms), tls_res) =
        tokio::join!(http_fut, quic_fut, tls_fut);

    let mut direct_tls_ok = false;
    let mut tls_rtt_ms = None;
    let mut body_probe_kb = None;
    let mut body_ok = true;
    let mut cert_mitm = false;
    let mut direct_err = None;

    match tls_res {
        Ok(mut tls) => {
            direct_tls_ok = true;
            tls_rtt_ms = Some(tls_started.elapsed().as_millis() as u32);
            if spec.check_body_probe {
                let (ok, kb) =
                    probe_tls_body_20kb(&mut tls, spec.host, Duration::from_millis(2200)).await;
                body_ok = ok;
                body_probe_kb = Some(kb);
                if !ok {
                    direct_err = Some(format!("Body stalled at {kb} KB (16KB throttle)"));
                }
            }
        }
        Err(TransportError::TlsCert(msg)) => {
            cert_mitm = true;
            direct_err = Some(format!("TLS certificate mismatch/MITM ({msg})"));
        }
        Err(e) => {
            direct_err = Some(format!("TLS handshake failed ({e})"));
        }
    }

    if direct_tls_ok && body_ok {
        return DirectStageOutcome {
            report: ServiceTargetReport {
                id: spec.id.to_string(),
                category: spec.category.to_string(),
                label: spec.label.to_string(),
                host: spec.host.to_string(),
                port: spec.port,
                status: ServiceCheckStatus::OkDirect,
                resolved_ip: Some(ip_str),
                dns_ms,
                dns_hijacked,
                tcp_ok: true,
                tcp_rtt_ms,
                tls_ok: Some(true),
                tls_rtt_ms,
                http_status,
                http_dpi_redirect,
                body_probe_kb,
                quic_ok,
                quic_rtt_ms,
                best_desync: None,
                strategies: Vec::new(),
                detail: Some("Direct TLS OK".to_string()),
            },
            resolved_ip: Some(ip),
            ws_endpoints: Vec::new(),
            needs_desync: false,
            port_override: None,
            ws_request_path: None,
            ws_target_hdr: None,
        };
    }

    if cert_mitm {
        return DirectStageOutcome {
            report: ServiceTargetReport {
                id: spec.id.to_string(),
                category: spec.category.to_string(),
                label: spec.label.to_string(),
                host: spec.host.to_string(),
                port: spec.port,
                status: ServiceCheckStatus::CertMitm,
                resolved_ip: Some(ip_str),
                dns_ms,
                dns_hijacked,
                tcp_ok: true,
                tcp_rtt_ms,
                tls_ok: Some(false),
                tls_rtt_ms: None,
                http_status,
                http_dpi_redirect,
                body_probe_kb,
                quic_ok,
                quic_rtt_ms,
                best_desync: None,
                strategies: Vec::new(),
                detail: direct_err,
            },
            resolved_ip: None,
            ws_endpoints: Vec::new(),
            needs_desync: false,
            port_override: None,
            ws_request_path: None,
            ws_target_hdr: None,
        };
    }

    let status = if direct_tls_ok && !body_ok {
        ServiceCheckStatus::DpiThrottle16k
    } else {
        ServiceCheckStatus::DpiTlsBlock
    };

    DirectStageOutcome {
        report: ServiceTargetReport {
            id: spec.id.to_string(),
            category: spec.category.to_string(),
            label: spec.label.to_string(),
            host: spec.host.to_string(),
            port: spec.port,
            status,
            resolved_ip: Some(ip_str),
            dns_ms,
            dns_hijacked,
            tcp_ok: true,
            tcp_rtt_ms,
            tls_ok: Some(direct_tls_ok),
            tls_rtt_ms,
            http_status,
            http_dpi_redirect,
            body_probe_kb,
            quic_ok,
            quic_rtt_ms,
            best_desync: None,
            strategies: Vec::new(),
            detail: direct_err,
        },
        resolved_ip: Some(ip),
        ws_endpoints: Vec::new(),
        needs_desync: true,
        port_override: None,
        ws_request_path: None,
        ws_target_hdr: None,
    }
}

/// Runs a single strategy wave (`WAVE1_STRATEGIES` or `WAVE2_STRATEGIES`) for one blocked target
/// with early exit once enough passing strategies are observed or the wave timeout hits.
#[allow(clippy::too_many_arguments)]
async fn run_target_strategy_wave(
    spec: TargetSpec,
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
) -> (Vec<StrategyProbeResult>, Option<(IpAddr, String)>) {
    let mut set = JoinSet::new();
    let endpoints: Vec<(IpAddr, String)> = if spec.check_ws_upgrade && !ws_endpoints.is_empty() {
        ws_endpoints.into_iter().take(3).collect()
    } else if let Some(ip) = primary_ip {
        vec![(ip, spec.host.to_string())]
    } else {
        return (Vec::new(), None);
    };
    let target_port = port_override.unwrap_or(spec.port);

    for &strat in wave {
        for (ep_ip, ep_host) in &endpoints {
            let ip_copy = *ep_ip;
            let host_copy = ep_host.clone();
            let compat_copy = compat.clone();
            let sem_copy = Arc::clone(&sem);
            let prot_copy = Arc::clone(&protector);
            let do_body = spec.check_body_probe;
            let do_ws = spec.check_ws_upgrade;
            let ws_path_c = ws_request_path.clone();
            let ws_hdr_c = ws_target_hdr.clone();
            set.spawn(async move {
                let res = probe_single_strategy(
                    ip_copy,
                    target_port,
                    host_copy.clone(),
                    compat_copy,
                    strat,
                    do_body,
                    do_ws,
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
    let mut winning_ep: Option<(IpAddr, String)> = None;
    let mut ok_count = 0usize;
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
            Ok(Some(Ok((item, ep_ip, ep_host)))) => {
                if item.ok {
                    ok_count += 1;
                    if winning_ep.is_none() {
                        winning_ep = Some((ep_ip, ep_host));
                    }
                    if ok_count >= max_wins_needed {
                        results.push(item);
                        break;
                    }
                    if grace_deadline.is_none() {
                        grace_deadline =
                            Some(tokio::time::Instant::now() + Duration::from_millis(400));
                    }
                }
                if !results
                    .iter()
                    .any(|r| r.strategy == item.strategy && (r.ok || !item.ok))
                {
                    if item.ok {
                        results.retain(|r| r.strategy != item.strategy);
                    }
                    results.push(item);
                }
            }
            Ok(Some(Err(_))) => continue,
            Ok(None) | Err(_) => break,
        }
    }
    set.abort_all();
    (results, winning_ep)
}

fn canonical_strategy_info(name: &str) -> Option<(DesyncStrategy, &'static str, u8)> {
    match name {
        "raw_split" => Some((DesyncStrategy::RawSplitSni, "raw_split", 4)),
        "raw_multisplit" => Some((DesyncStrategy::RawMultiSplitSni, "raw_multisplit", 3)),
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
        "disoob" => Some((DesyncStrategy::DisOobTlsRec, "disoob", 0)),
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
) -> Option<(DesyncStrategy, &'static str)> {
    let (best_name, _) =
        wins.into_iter()
            .max_by(|(name_a, (cnt_a, rtt_a)), (name_b, (cnt_b, rtt_b))| {
                let avg_a = rtt_a / u64::from((*cnt_a).max(1));
                let avg_b = rtt_b / u64::from((*cnt_b).max(1));
                let bias_a = canonical_strategy_info(name_a)
                    .map(|(_, _, b)| b)
                    .unwrap_or(0);
                let bias_b = canonical_strategy_info(name_b)
                    .map(|(_, _, b)| b)
                    .unwrap_or(0);
                cnt_a
                    .cmp(cnt_b)
                    .then_with(|| avg_b.cmp(&avg_a))
                    .then_with(|| bias_a.cmp(&bias_b))
            })?;
    canonical_strategy_info(best_name).map(|(strat, canon, _)| (strat, canon))
}

/// Pure summary builder computing counts, blockers, and winning desync recommendation
/// both globally and per service category (`youtube`, `discord`, `telegram`, etc.).
pub fn build_summary(
    base_internet_ok: bool,
    working_doh_servers: Vec<String>,
    quic_blocked: bool,
    targets: &[ServiceTargetReport],
) -> AvailabilityDiagSummary {
    let mut direct_ok_count = 0u32;
    let mut bypass_ok_count = 0u32;
    let mut blocked_count = 0u32;
    let mut telegram_ip_blocked = false;
    let mut strat_wins: HashMap<&'static str, (u32, u64)> = HashMap::new();
    let mut cat_wins: HashMap<String, HashMap<&'static str, (u32, u64)>> = HashMap::new();
    let mut recommended_telegram_dc_ips = BTreeMap::new();

    let mut telegram_ws_passing = false;

    for t in targets {
        match t.status {
            ServiceCheckStatus::OkDirect => direct_ok_count += 1,
            ServiceCheckStatus::OkWithDesync => bypass_ok_count += 1,
            ServiceCheckStatus::DpiTlsBlock
            | ServiceCheckStatus::DpiThrottle16k
            | ServiceCheckStatus::IpTcpBlocked
            | ServiceCheckStatus::DnsBlocked
            | ServiceCheckStatus::CertMitm
            | ServiceCheckStatus::NetworkOffline => blocked_count += 1,
        }
        if t.id.starts_with("telegram_ws")
            && matches!(
                t.status,
                ServiceCheckStatus::OkDirect | ServiceCheckStatus::OkWithDesync
            )
        {
            telegram_ws_passing = true;
            if let Some(ref ip_str) = t.resolved_ip {
                if ip_str.parse::<IpAddr>().is_ok_and(is_telegram_dc_ip) {
                    let dc = if t.id.contains('4') { 4u8 } else { 2u8 };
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
        for s in &t.strategies {
            if s.ok {
                let Some((_, canon, _)) = canonical_strategy_info(s.strategy.as_str()) else {
                    continue;
                };
                let rtt = u64::from(s.tls_rtt_ms.unwrap_or(500));
                let entry = strat_wins.entry(canon).or_insert((0, 0));
                entry.0 += 1;
                entry.1 += rtt;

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
        }
    }

    let (recommended_desync_mode, recommended_strategy_label) =
        match rank_winning_strategy(strat_wins) {
            Some((strat, name)) => (Some(strategy_to_desync_mode(strat)), Some(name.to_string())),
            None => (None, None),
        };

    let mut recommended_category_modes = BTreeMap::new();
    for (cat, wins) in cat_wins {
        if let Some((strat, _)) = rank_winning_strategy(wins) {
            recommended_category_modes.insert(cat, strategy_to_desync_mode(strat));
        }
    }

    if telegram_ws_passing {
        telegram_ip_blocked = false;
    }

    let verdict_code = if !base_internet_ok {
        "network_offline"
    } else if recommended_desync_mode.is_some() {
        "desync_recommended"
    } else if telegram_ip_blocked && blocked_count == 0 {
        "telegram_ip_blocked"
    } else if blocked_count > 0 {
        "dpi_or_ip_blocked"
    } else {
        "all_direct_ok"
    }
    .to_string();

    AvailabilityDiagSummary {
        base_internet_ok,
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
        verdict_code,
    }
}

/// Runs fast, staged parallel availability and 2-wave DPI strategy selection (Quick <=12s, Full <=22s)
/// with protected DoH-first resolution, real-time `DiagProgressEvent` streaming, and cancellation.
pub async fn run_availability_diagnostics_with_progress(
    req: &AvailabilityDiagRequest,
    protector: SharedProtector,
    progress: Option<DiagProgressSink>,
    cancel: Arc<AtomicBool>,
) -> AvailabilityDiagReport {
    let started = Instant::now();
    let hard_cap = Duration::from_secs(if req.mode == AvailabilityDiagMode::Quick {
        14
    } else {
        24
    });
    let hard_deadline = tokio::time::Instant::now() + hard_cap;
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

    // Stage 1: probe 4 DoH resolvers concurrently (< 1.6s)
    let (d0, d1, d2, d3) = tokio::join!(
        probe_doh_endpoint(DOH_ENDPOINTS[0], phase1_timeout, protector.as_ref()),
        probe_doh_endpoint(DOH_ENDPOINTS[1], phase1_timeout, protector.as_ref()),
        probe_doh_endpoint(DOH_ENDPOINTS[2], phase1_timeout, protector.as_ref()),
        probe_doh_endpoint(DOH_ENDPOINTS[3], phase1_timeout, protector.as_ref()),
    );
    let mut working_doh: Vec<WorkingDoh> = [d0, d1, d2, d3].into_iter().flatten().collect();
    working_doh.sort_by_key(|d| d.rtt_ms);
    let working_doh_labels: Vec<String> = working_doh
        .iter()
        .map(|d| format!("{} ({} ms)", d.label, d.rtt_ms))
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

    let (yaru_ok, vk_ok, cf_quic_ok) = tokio::join!(
        probe_base_host("ya.ru", &working_doh, phase1_timeout, protector.as_ref()),
        async {
            if req.mode == AvailabilityDiagMode::Full {
                probe_base_host("vk.com", &working_doh, phase1_timeout, protector.as_ref()).await
            } else {
                false
            }
        },
        async {
            if req.mode == AvailabilityDiagMode::Full {
                let (ok, _) = probe_quic_443(
                    IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                    Duration::from_millis(1000),
                    protector.as_ref(),
                )
                .await;
                Some(ok)
            } else {
                None
            }
        }
    );
    let base_internet_ok = yaru_ok || vk_ok || !working_doh.is_empty();

    let mut specs: Vec<TargetSpec> = QUICK_TARGETS.to_vec();
    if req.mode == AvailabilityDiagMode::Full {
        specs.extend_from_slice(FULL_EXTRA_TARGETS);
    }
    let total_targets = specs.len().max(1);

    emit_stage_progress(&progress, "direct", 18, started, None, None);

    // Stage 2: Direct reachability across all targets concurrently
    let mut direct_set = JoinSet::new();
    for (idx, spec) in specs.iter().copied().enumerate() {
        let doh_c = working_doh.clone();
        let compat_c = req.compat_profile.clone();
        let sem_c = Arc::clone(&sem);
        let prot_c = Arc::clone(&protector);
        let mode = req.mode;
        direct_set.spawn(async move {
            let outcome = probe_target_direct_stage(
                spec,
                mode,
                base_internet_ok,
                doh_c,
                compat_c,
                sem_c,
                prot_c,
            )
            .await;
            (idx, spec, outcome)
        });
    }

    let mut outcomes: Vec<Option<(TargetSpec, DirectStageOutcome)>> =
        std::iter::repeat_with(|| None).take(specs.len()).collect();
    let mut direct_done = 0usize;
    while let Some(res) = direct_set.join_next().await {
        if let Ok((idx, spec, outcome)) = res {
            direct_done += 1;
            let pct = 18 + ((direct_done * 20) / total_targets) as u8;
            let st_label = if outcome.report.status == ServiceCheckStatus::OkDirect {
                "ok_direct"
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
                spec,
                st_label,
                &outcome.report,
            );
            outcomes[idx] = Some((spec, outcome));
        }
        if cancel.load(Ordering::Relaxed) {
            direct_set.abort_all();
            break;
        }
    }

    let tls_timeout = Duration::from_millis(if req.mode == AvailabilityDiagMode::Quick {
        1800
    } else {
        2100
    });

    // Stage 3: Wave 1 core strategies concurrently for targets needing desync
    let wave1_rem = hard_deadline
        .saturating_duration_since(tokio::time::Instant::now())
        .min(Duration::from_millis(4500));
    let mut pending_indices: Vec<usize> = outcomes
        .iter()
        .enumerate()
        .filter_map(|(idx, slot)| {
            slot.as_ref()
                .and_then(|(_, out)| out.needs_desync.then_some(idx))
        })
        .collect();

    if !pending_indices.is_empty() && !cancel.load(Ordering::Relaxed) && !wave1_rem.is_zero() {
        emit_stage_progress(&progress, "wave1", 40, started, None, None);

        let mut wave1_set = JoinSet::new();
        for &idx in &pending_indices {
            if let Some((spec, out)) = outcomes[idx].as_ref() {
                let spec_c = *spec;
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
                    let (results, win_ep) = run_target_strategy_wave(
                        spec_c,
                        primary_ip,
                        ws_eps,
                        port_ov,
                        ws_path_c,
                        ws_hdr_c,
                        &WAVE1_STRATEGIES,
                        2,
                        wave1_rem,
                        tls_timeout,
                        compat_c,
                        sem_c,
                        prot_c,
                        cancel_c,
                    )
                    .await;
                    (idx, results, win_ep)
                });
            }
        }

        let mut still_blocked = Vec::new();
        let w1_total = pending_indices.len().max(1);
        let mut w1_done = 0usize;
        while let Some(res) = wave1_set.join_next().await {
            if let Ok((idx, results, win_ep)) = res {
                w1_done += 1;
                if let Some((spec, out)) = outcomes[idx].as_mut() {
                    out.report.strategies.extend(results);
                    out.report
                        .strategies
                        .sort_by_key(|r| strategy_order_rank(&r.strategy));
                    let best = pick_best_from_results(&out.report.strategies);
                    if let Some(ref b) = best {
                        out.report.status = ServiceCheckStatus::OkWithDesync;
                        out.report.best_desync = Some(b.clone());
                        out.report.detail = Some(format!("Bypassed with {b}"));
                        out.needs_desync = false;
                        if let Some((wip, whost)) = win_ep {
                            out.report.resolved_ip = Some(wip.to_string());
                            out.report.host = whost;
                        }
                        emit_target_progress(
                            &progress,
                            "wave1",
                            40 + ((w1_done * 28) / w1_total) as u8,
                            started,
                            *spec,
                            "ok_desync",
                            &out.report,
                        );
                    } else {
                        still_blocked.push(idx);
                        emit_target_progress(
                            &progress,
                            "wave1",
                            40 + ((w1_done * 28) / w1_total) as u8,
                            started,
                            *spec,
                            "probing",
                            &out.report,
                        );
                    }
                }
            }
        }
        pending_indices = still_blocked;
    }

    // Skip redundant secondary targets for categories that already have a working strategy
    // so Wave 2 focuses all time/sockets on still-blocked categories (e.g., Discord on mobile).
    let passing_categories: HashSet<&'static str> = outcomes
        .iter()
        .flatten()
        .filter_map(|(spec, out)| {
            matches!(
                out.report.status,
                ServiceCheckStatus::OkDirect | ServiceCheckStatus::OkWithDesync
            )
            .then_some(spec.category)
        })
        .collect();
    pending_indices.retain(|&idx| {
        outcomes[idx].as_ref().is_some_and(|(spec, _)| {
            spec.category == "reference" || !passing_categories.contains(spec.category)
        })
    });

    // Stage 4: Wave 2 deep custom, hybrid & fake-TTL strategies ONLY for still-blocked categories
    let wave2_rem = hard_deadline.saturating_duration_since(tokio::time::Instant::now());
    if !pending_indices.is_empty()
        && !cancel.load(Ordering::Relaxed)
        && wave2_rem >= Duration::from_millis(600)
    {
        emit_stage_progress(&progress, "wave2", 70, started, None, None);

        let wave2_budget = wave2_rem.min(Duration::from_millis(8500));
        let mut wave2_set = JoinSet::new();
        for &idx in &pending_indices {
            if let Some((spec, out)) = outcomes[idx].as_ref() {
                let spec_c = *spec;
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
                    let (results, win_ep) = run_target_strategy_wave(
                        spec_c,
                        primary_ip,
                        ws_eps,
                        port_ov,
                        ws_path_c,
                        ws_hdr_c,
                        &WAVE2_STRATEGIES,
                        1,
                        wave2_budget,
                        tls_timeout,
                        compat_c,
                        sem_c,
                        prot_c,
                        cancel_c,
                    )
                    .await;
                    (idx, results, win_ep)
                });
            }
        }

        let w2_total = pending_indices.len().max(1);
        let mut w2_done = 0usize;
        while let Some(res) = wave2_set.join_next().await {
            if let Ok((idx, results, win_ep)) = res {
                w2_done += 1;
                if let Some((spec, out)) = outcomes[idx].as_mut() {
                    out.report.strategies.extend(results);
                    out.report
                        .strategies
                        .sort_by_key(|r| strategy_order_rank(&r.strategy));
                    let best = pick_best_from_results(&out.report.strategies);
                    if let Some(ref b) = best {
                        out.report.status = ServiceCheckStatus::OkWithDesync;
                        out.report.best_desync = Some(b.clone());
                        out.report.detail = Some(format!("Bypassed with {b}"));
                        if let Some((wip, whost)) = win_ep {
                            out.report.resolved_ip = Some(wip.to_string());
                            out.report.host = whost;
                        }
                    }
                    emit_target_progress(
                        &progress,
                        "wave2",
                        70 + ((w2_done * 26) / w2_total) as u8,
                        started,
                        *spec,
                        if best.is_some() {
                            "ok_desync"
                        } else {
                            "blocked"
                        },
                        &out.report,
                    );
                }
            }
        }
    }

    // Final Telegram WS Relay fallback when direct gateways failed even after Wave 1 + Wave 2
    if let Some(ref relay_url) = req.compat_profile.telegram_ws_relay_url {
        if base_internet_ok && !cancel.load(Ordering::Relaxed) {
            for slot in &mut outcomes {
                let Some((spec, out)) = slot.as_mut() else {
                    continue;
                };
                if !spec.check_ws_upgrade
                    || out.ws_request_path.is_some()
                    || matches!(
                        out.report.status,
                        ServiceCheckStatus::OkDirect | ServiceCheckStatus::OkWithDesync
                    )
                {
                    continue;
                }
                if let Some(mut relay_out) = probe_telegram_ws_relay_direct(
                    *spec,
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
                        let (results, win_ep) = run_target_strategy_wave(
                            *spec,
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
                        relay_out.report.strategies.extend(results);
                        if let Some(b) = pick_best_from_results(&relay_out.report.strategies) {
                            relay_out.report.status = ServiceCheckStatus::OkWithDesync;
                            relay_out.report.best_desync = Some(b.clone());
                            relay_out.report.detail = Some(format!("WS Relay bypassed with {b}"));
                            relay_out.needs_desync = false;
                            if let Some((wip, whost)) = win_ep {
                                relay_out.report.resolved_ip = Some(wip.to_string());
                                relay_out.report.host = whost;
                            }
                        }
                    }
                    *out = relay_out;
                }
            }
        }
    }

    // Final built-in/manual Cloudflare Proxy pool fallback when direct Telegram WS failed Wave 1 + Wave 2
    if req.compat_profile.telegram_cf_proxy_enabled
        && base_internet_ok
        && !cancel.load(Ordering::Relaxed)
    {
        for slot in &mut outcomes {
            let Some((spec, out)) = slot.as_mut() else {
                continue;
            };
            if !spec.check_ws_upgrade
                || matches!(
                    out.report.status,
                    ServiceCheckStatus::OkDirect | ServiceCheckStatus::OkWithDesync
                )
            {
                continue;
            }
            if let Some(cf_out) = probe_telegram_cf_proxy_direct(
                *spec,
                &req.compat_profile,
                tls_timeout,
                protector.as_ref(),
            )
            .await
            {
                emit_target_progress(
                    &progress,
                    "cf_proxy",
                    96,
                    started,
                    *spec,
                    "ok_desync",
                    &cf_out.report,
                );
                *out = cf_out;
            }
        }
    }

    let targets: Vec<ServiceTargetReport> = outcomes
        .into_iter()
        .flatten()
        .map(|(_, out)| out.report)
        .collect();

    let mut quic_any_ok = cf_quic_ok == Some(true);
    let mut quic_any_fail = cf_quic_ok == Some(false);
    for t in &targets {
        match t.quic_ok {
            Some(true) => quic_any_ok = true,
            Some(false) => quic_any_fail = true,
            None => {}
        }
    }
    let quic_blocked = !quic_any_ok && quic_any_fail;

    let summary = build_summary(base_internet_ok, working_doh_labels, quic_blocked, &targets);
    let was_cancelled = cancel.load(Ordering::Relaxed);
    emit_stage_progress(
        &progress,
        if was_cancelled { "cancelled" } else { "done" },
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::socket::NoopProtector;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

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
                http_status: None,
                http_dpi_redirect: false,
                body_probe_kb: Some(20),
                quic_ok: Some(false),
                quic_rtt_ms: None,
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
                http_status: None,
                http_dpi_redirect: false,
                body_probe_kb: None,
                quic_ok: None,
                quic_rtt_ms: None,
                best_desync: None,
                strategies: Vec::new(),
                detail: None,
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
            spec,
            AvailabilityDiagMode::Quick,
            true,
            Vec::new(),
            LocalCompatProfile::default(),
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
                http_status: None,
                http_dpi_redirect: false,
                body_probe_kb: Some(20),
                quic_ok: Some(false),
                quic_rtt_ms: None,
                best_desync: Some("raw_multisplit".to_string()),
                strategies: vec![StrategyProbeResult {
                    strategy: "raw_multisplit".to_string(),
                    ok: true,
                    tls_rtt_ms: Some(100),
                    body_ok: Some(true),
                    error: None,
                }],
                detail: None,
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
                http_status: None,
                http_dpi_redirect: false,
                body_probe_kb: None,
                quic_ok: Some(false),
                quic_rtt_ms: None,
                best_desync: Some("mss_split".to_string()),
                strategies: vec![StrategyProbeResult {
                    strategy: "mss_split".to_string(),
                    ok: true,
                    tls_rtt_ms: Some(85),
                    body_ok: None,
                    error: None,
                }],
                detail: None,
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
            http_status: None,
            http_dpi_redirect: false,
            body_probe_kb: None,
            quic_ok: None,
            quic_rtt_ms: None,
            best_desync: Some("hybrid_mss_oob".to_string()),
            strategies: vec![StrategyProbeResult {
                strategy: "hybrid_mss_oob".to_string(),
                ok: true,
                tls_rtt_ms: Some(125),
                body_ok: None,
                error: None,
            }],
            detail: None,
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
                http_status: None,
                http_dpi_redirect: false,
                body_probe_kb: None,
                quic_ok: None,
                quic_rtt_ms: None,
                best_desync: None,
                strategies: Vec::new(),
                detail: None,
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
                http_status: None,
                http_dpi_redirect: false,
                body_probe_kb: None,
                quic_ok: None,
                quic_rtt_ms: None,
                best_desync: Some("cf_ws80".to_string()),
                strategies: Vec::new(),
                detail: Some("CF Proxy WS/80 101 OK (pclead.co.uk @ 162.159.136.232)".to_string()),
            },
        ];

        let summary = build_summary(true, vec![], false, &targets);
        assert!(!summary.telegram_ip_blocked);
        assert!(summary.recommended_telegram_dc_ips.is_empty());
        assert_eq!(summary.bypass_ok_count, 1);
    }
}
