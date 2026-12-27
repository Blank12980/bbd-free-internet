use crate::dns::{
    build_dns_query, extract_dns_answers, resolve_dns_doh, resolve_dns_doh_with_desync_fallback,
    resolve_dns_via_smart_provider,
};
use crate::error::TransportError;
use crate::local_compat::{
    strategy_tcp_mss, strategy_tcp_window_clamp, DesyncFirstWriteStream, DesyncStrategy,
};
use crate::socket::{connect_tcp_protected_with_opts, SharedProtector, SocketProtector};
use crate::tls::{connect_tls_stream, TlsClientProfile};
use bootfi_model::{is_private_or_lan_ip, BlockRootCause, LocalCompatProfile, SmartDnsProvider};
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::task::JoinSet;

use super::http_l7::{probe_tls_http_l7, L7ProbeSpec};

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
    let tx_id: u16 = rand::random();
    if let Ok(q) = build_dns_query(tx_id, canary_host, 1) {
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
            let tx_id: u16 = rand::random();
            let Ok(query) = build_dns_query(tx_id, &canary, 1) else {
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

/// Input bundle for `probe_target_via_smart_dns`.
pub struct SmartDnsProbeReq<'a> {
    pub candidates: &'a [ActiveSmartDns],
    pub bootstrap_doh: &'a [(SocketAddr, &'a str, &'a str)],
    pub host: &'a str,
    pub port: u16,
    pub l7_spec: &'a L7ProbeSpec,
    pub desync_hint: Option<DesyncStrategy>,
    pub compat: &'a LocalCompatProfile,
    pub timeout: Duration,
}

/// Phase B: End-to-end L7 verification of top Smart DNS candidates for a target, returning up to 2 winners (#1 + backup).
pub async fn probe_target_via_smart_dns(
    req: SmartDnsProbeReq<'_>,
    protector: SharedProtector,
) -> Vec<SmartDnsWin> {
    let SmartDnsProbeReq {
        candidates,
        bootstrap_doh,
        host,
        port,
        l7_spec,
        desync_hint,
        compat,
        timeout,
    } = req;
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
            let tx_id: u16 = rand::random();
            let query = build_dns_query(tx_id, &host_c, 1).ok()?;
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

pub(super) async fn resolve_node_ip(
    host: &str,
    port: u16,
    bootstrap_doh: &[(SocketAddr, &str, &str)],
    protector: &dyn SocketProtector,
) -> Option<SocketAddr> {
    if let Ok(ip) = host.trim().parse::<IpAddr>() {
        if is_private_or_lan_ip(ip) && !crate::wss_relay::allow_test_loopback(ip) {
            return None;
        }
        return Some(SocketAddr::new(ip, port));
    }
    let tls = TlsClientProfile::default();
    for qtype in [1u16, 28u16] {
        let tx_id: u16 = rand::random();
        if let Ok(q) = build_dns_query(tx_id, host, qtype) {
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
    // Only fall back to OS DNS when caller provided no DoH bootstrap servers.
    if bootstrap_doh.is_empty() {
        if let Ok(Ok(addrs)) = tokio::time::timeout(
            Duration::from_millis(1500),
            tokio::net::lookup_host((host, port)),
        )
        .await
        {
            return addrs.into_iter().find(|sa| !is_private_or_lan_ip(sa.ip()));
        }
    }
    None
}
