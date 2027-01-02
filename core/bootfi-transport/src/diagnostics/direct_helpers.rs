use crate::diag_l7::probe_tls_http_l7;
use crate::error::TransportError;
use crate::local_compat::DesyncStrategy;
use crate::socket::{connect_tcp_protected, SharedProtector};
use crate::tls::{connect_tls_stream, TlsClientProfile};
use bootfi_model::{BlockRootCause, DiagProgressEvent, ServiceTargetReport};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use super::http_probe::*;
use super::targets::*;
use super::DiagProgressSink;

pub(super) struct DirectStageOutcome {
    pub(super) report: ServiceTargetReport,
    pub(super) resolved_ip: Option<IpAddr>,
    pub(super) alt_ips: Vec<IpAddr>,
    pub(super) ws_endpoints: Vec<(IpAddr, String)>,
    pub(super) needs_desync: bool,
    pub(super) needs_geo_ip_bypass: bool,
    pub(super) combo_desync: Option<DesyncStrategy>,
    pub(super) outer_desync: Option<DesyncStrategy>,
    pub(super) edge_ip_override: Option<IpAddr>,
    pub(super) used_cf_edge: bool,
    pub(super) port_override: Option<u16>,
    pub(super) ws_request_path: Option<String>,
    pub(super) ws_target_hdr: Option<String>,
}

pub(super) fn emit_stage_progress(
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

pub(super) fn root_cause_token(rc: BlockRootCause) -> &'static str {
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

pub(super) fn emit_target_progress(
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

pub(super) struct DirectTlsL7Result {
    pub(super) retry_after: Option<String>,
    pub(super) direct_tls_ok: bool,
    pub(super) tls_rtt_ms: Option<u32>,
    pub(super) ttfb_ms: Option<u32>,
    pub(super) throughput_kbps: Option<u32>,
    pub(super) http_status: Option<u16>,
    pub(super) http_dpi_redirect: bool,
    pub(super) body_probe_kb: Option<u32>,
    pub(super) body_ok: bool,
    pub(super) cert_mitm: bool,
    pub(super) direct_err: Option<String>,
    pub(super) l7_root_cause: BlockRootCause,
}

pub(super) async fn probe_direct_tls_and_l7(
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
    let mut ttfb_ms = None;
    let mut throughput_kbps = None;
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
                ttfb_ms = l7.ttfb_ms;
                throughput_kbps = l7.throughput_kbps;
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
                    // Stage 2.4: Any mid-body cutoff (>= 4 KB) indicates a hosting/DPI stall,
                    // not only the legacy 15–17 KB slice.
                    l7_root_cause = if kb >= 4 {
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
        ttfb_ms,
        throughput_kbps,
        http_status,
        http_dpi_redirect,
        body_probe_kb,
        body_ok,
        cert_mitm,
        direct_err,
        l7_root_cause,
    }
}

pub(super) type CheckedPath = (IpAddr, Option<u32>, DirectTlsL7Result);

pub(super) fn is_decisive_direct_result(result: &DirectTlsL7Result) -> bool {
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
pub(super) async fn select_checked_path(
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

pub(super) async fn race_tcp_connect_candidates(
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
