use crate::dns::{
    build_dns_query, extract_dns_answers, resolve_dns_doh, resolve_dns_doh_desync,
    resolve_dns_doh_with_desync_fallback, resolve_dns_dot, resolve_dns_dot_desync,
};
use crate::socket::{SharedProtector, SocketProtector};
use crate::tls::TlsClientProfile;
use crate::whatsapp_vip::prioritize_distinct_prefix_ips;
use bootfi_model::{is_private_or_lan_ip, LocalCompatProfile};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::task::JoinSet;

#[derive(Clone, Copy)]
pub(super) struct DohEndpoint {
    pub(super) ip: [u8; 4],
    pub(super) label: &'static str,
    pub(super) host: &'static str,
    pub(super) path: &'static str,
}

pub(super) const PRIMARY_DOH_ENDPOINTS: &[DohEndpoint] = &[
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

pub(super) const SECONDARY_DOH_ENDPOINTS: &[DohEndpoint] = &[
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
pub(super) struct WorkingDoh {
    pub(super) addr: SocketAddr,
    pub(super) host: &'static str,
    pub(super) path: &'static str,
    pub(super) label: &'static str,
    pub(super) rtt_ms: u32,
    pub(super) use_desync: bool,
}

pub(super) fn doh_desync_compat() -> LocalCompatProfile {
    LocalCompatProfile {
        tcp_split_pos: Some(2),
        tls_record_split: true,
        ..Default::default()
    }
}

pub(super) async fn probe_doh_endpoint(
    ep: DohEndpoint,
    timeout: Duration,
    use_desync: bool,
    protector: &dyn SocketProtector,
) -> Option<WorkingDoh> {
    let tx_id: u16 = rand::random();
    let query = build_dns_query(tx_id, "example.com", 1).ok()?;
    let tls = TlsClientProfile::default();
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ep.ip)), 443);
    let started = Instant::now();
    let resp = if use_desync {
        let compat = doh_desync_compat();
        resolve_dns_doh_desync(
            crate::dns::DohDesyncQuery {
                server: addr,
                host_header: ep.host,
                path: ep.path,
                query: &query,
                tls_profile: &tls,
                compat: &compat,
                timeout,
            },
            protector,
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

pub(super) async fn probe_doh_batch(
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

pub(super) async fn resolve_via_doh_ips(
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
pub(super) async fn discover_binding(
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

pub(super) fn prioritize_paths(ips: &mut Vec<IpAddr>, hints: &[IpAddr]) {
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

pub(super) const DOT_FALLBACK_ENDPOINTS: &[DohEndpoint] = &[
    DohEndpoint {
        ip: [1, 1, 1, 1],
        label: "1.1.1.1:853",
        host: "one.one.one.one",
        path: "",
    },
    DohEndpoint {
        ip: [9, 9, 9, 9],
        label: "9.9.9.9:853",
        host: "dns.quad9.net",
        path: "",
    },
];

pub(super) async fn probe_dot_fallback(
    timeout: Duration,
    protector: &SharedProtector,
) -> Option<WorkingDoh> {
    let mut set = JoinSet::new();
    for &ep in DOT_FALLBACK_ENDPOINTS {
        let prot_c = Arc::clone(protector);
        set.spawn(async move {
            let tx_id: u16 = rand::random();
            let query = build_dns_query(tx_id, "example.com", 1).ok()?;
            let tls = TlsClientProfile::default();
            let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ep.ip)), 853);
            let started = Instant::now();
            let resp = resolve_dns_dot(addr, ep.host, &query, &tls, timeout, prot_c.as_ref()).await;
            let (resp_ok, used_desync) = match resp {
                Ok(r) => (r, false),
                Err(_) => {
                    let compat = doh_desync_compat();
                    let r = resolve_dns_dot_desync(
                        addr,
                        ep.host,
                        &query,
                        &tls,
                        &compat,
                        timeout,
                        prot_c.as_ref(),
                    )
                    .await
                    .ok()?;
                    (r, true)
                }
            };
            let (ips, _) = extract_dns_answers(&resp_ok)?;
            if !ips.iter().any(|ip| !is_private_or_lan_ip(*ip)) {
                return None;
            }
            Some(WorkingDoh {
                addr,
                host: ep.host,
                path: "",
                label: ep.label,
                rtt_ms: started.elapsed().as_millis() as u32,
                use_desync: used_desync,
            })
        });
    }
    while let Some(joined) = set.join_next().await {
        if let Ok(Some(hit)) = joined {
            set.abort_all();
            return Some(hit);
        }
    }
    None
}

async fn resolve_via_dot_ips(
    host: &str,
    dot_ep: &WorkingDoh,
    dns_timeout: Duration,
    protector: &SharedProtector,
) -> (Vec<IpAddr>, Option<u32>) {
    let started = Instant::now();
    let tls = TlsClientProfile::default();
    let compat = doh_desync_compat();
    let mut set = JoinSet::new();
    for qtype in [1u16, 28u16] {
        let id = rand::random();
        let expected_host = host.trim_end_matches('.').to_ascii_lowercase();
        let Ok(query) = build_dns_query(id, host, qtype) else {
            continue;
        };
        let addr = dot_ep.addr;
        let dot_host = dot_ep.host;
        let use_desync = dot_ep.use_desync;
        let tls_c = tls.clone();
        let compat_c = compat.clone();
        let prot_c = Arc::clone(protector);
        set.spawn(async move {
            let mut ips_out = Vec::with_capacity(4);
            let res = if use_desync {
                resolve_dns_dot_desync(
                    addr,
                    dot_host,
                    &query,
                    &tls_c,
                    &compat_c,
                    dns_timeout,
                    prot_c.as_ref(),
                )
                .await
            } else {
                resolve_dns_dot(addr, dot_host, &query, &tls_c, dns_timeout, prot_c.as_ref()).await
            };
            if let Ok(resp) = res {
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

/// Resolves a domain to up to 6 non-private IPs across distinct prefixes (IPv4 preferred) using
/// protected DoH or verified DoT (port 853) fallback strictly (never leaking plaintext DNS).
pub(super) async fn resolve_target_ips(
    host: &str,
    _port: u16,
    doh_list: &[WorkingDoh],
    dns_timeout: Duration,
    protector: &SharedProtector,
) -> (Vec<IpAddr>, Option<u32>, bool) {
    let only_doh: Vec<WorkingDoh> = doh_list
        .iter()
        .filter(|d| d.addr.port() != 853)
        .cloned()
        .collect();
    if !only_doh.is_empty() {
        let (ips, ms) = resolve_via_doh_ips(host, &only_doh, dns_timeout, protector).await;
        if !ips.is_empty() {
            return (ips, ms, false);
        }
    }
    if let Some(dot_ep) = doh_list.iter().find(|d| d.addr.port() == 853) {
        let (ips, ms) = resolve_via_dot_ips(host, dot_ep, dns_timeout, protector).await;
        if !ips.is_empty() {
            return (ips, ms, false);
        }
    }
    // Last-resort direct verified DoT probe if caller passed an empty DoH list.
    if doh_list.is_empty() {
        if let Some(dot_ep) =
            probe_dot_fallback(dns_timeout.min(Duration::from_millis(1200)), protector).await
        {
            let (ips, ms) = resolve_via_dot_ips(host, &dot_ep, dns_timeout, protector).await;
            return (ips, ms, false);
        }
    }
    (Vec::new(), None, false)
}

pub(super) async fn resolve_target_ip(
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
