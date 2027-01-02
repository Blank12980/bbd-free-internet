use bootfi_model::{
    DnsConfig, LocalCompatProfile, NetworkGeneration, NodeConfig, NodeKind, PolicyVersion,
    SecretBundle,
};
use bootfi_transport::{
    resolve_dns_doh, resolve_dns_doh_desync, resolve_dns_dot, resolve_dns_dot_desync,
    resolve_dns_udp, SharedProtector, SocketProtector, TlsClientProfile, TransportError,
};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use super::caches::*;
use super::dns_plan::*;
use super::health_and_policy::*;

pub(super) struct DirectDnsArgs<'a> {
    pub(super) node: &'a NodeConfig,
    pub(super) dns_cfg: &'a DnsConfig,
    pub(super) query: &'a [u8],
    pub(super) fallback_dns: SocketAddr,
    pub(super) secrets: &'a SecretBundle,
    pub(super) timeout: Duration,
    pub(super) tls: &'a TlsClientProfile,
    pub(super) net_gen: NetworkGeneration,
    pub(super) policy_ver: PolicyVersion,
    pub(super) doh_cache: &'a DohWinnerCache,
    pub(super) doh_pool: Option<&'a Arc<bootfi_transport::DohConnectionPool>>,
    pub(super) live_epoch: &'a AtomicU64,
    pub(super) expected_epoch: u64,
    pub(super) allow_ipv6: bool,
    pub(super) protector: &'a SharedProtector,
    pub(super) prot_ref: &'a dyn SocketProtector,
    pub(super) default_transport: &'static str,
    pub(super) default_label: String,
    pub(super) dns_fp: u64,
}

pub(super) async fn resolve_dns_direct_or_compat(args: DirectDnsArgs<'_>) -> DnsResolutionOutcome {
    let DirectDnsArgs {
        node,
        dns_cfg,
        query,
        fallback_dns,
        secrets,
        timeout,
        tls,
        net_gen,
        policy_ver,
        doh_cache,
        doh_pool,
        live_epoch,
        expected_epoch,
        allow_ipv6,
        protector,
        prot_ref,
        default_transport,
        default_label,
        dns_fp,
    } = args;
    let _ = (fallback_dns, secrets, protector);
    let prefer_v4 = matches!(node.kind, NodeKind::LocalCompat(ref c) if c.prefer_ipv4);
    let local_compat = match &node.kind {
        NodeKind::LocalCompat(c) => c.clone(),
        _ => LocalCompatProfile::default(),
    };
    let per_try_timeout = timeout.min(Duration::from_millis(1200));
    let node_cache_key = if matches!(node.kind, NodeKind::Direct | NodeKind::LocalCompat(_)) {
        "local"
    } else {
        node.id.as_str()
    };

    if matches!(dns_cfg, DnsConfig::DoH { .. }) {
        if let Some(cached) = doh_cache.get(net_gen, policy_ver, node_cache_key, dns_fp) {
            let cached_res = match (doh_pool, cached.use_desync) {
                (Some(pool), true) => {
                    pool.resolve_doh(
                        cached.addr,
                        &cached.host,
                        &cached.path,
                        query,
                        tls,
                        Some(&local_compat),
                        per_try_timeout,
                        prot_ref,
                    )
                    .await
                }
                (Some(pool), false) => {
                    pool.resolve_doh(
                        cached.addr,
                        &cached.host,
                        &cached.path,
                        query,
                        tls,
                        None,
                        per_try_timeout,
                        prot_ref,
                    )
                    .await
                }
                (None, true) => {
                    resolve_dns_doh_desync(
                        bootfi_transport::DohDesyncQuery {
                            server: cached.addr,
                            host_header: &cached.host,
                            path: &cached.path,
                            query,
                            tls_profile: tls,
                            compat: &local_compat,
                            timeout: per_try_timeout,
                        },
                        prot_ref,
                    )
                    .await
                }
                (None, false) => {
                    resolve_dns_doh(
                        cached.addr,
                        &cached.host,
                        &cached.path,
                        query,
                        tls,
                        per_try_timeout,
                        prot_ref,
                    )
                    .await
                }
            };
            match cached_res {
                Ok(resp) => {
                    doh_cache.record_success(
                        net_gen,
                        policy_ver,
                        node_cache_key,
                        dns_fp,
                        cached.addr,
                    );
                    return DnsResolutionOutcome {
                        result: Ok(resp),
                        transport: "doh",
                        provider_label: cached.host,
                        using_fallback: cached.is_backup,
                        fallback_reason: cached.is_backup.then(|| "cached_backup_doh".to_string()),
                    };
                }
                Err(err @ TransportError::TlsCert(_)) => {
                    if live_epoch.load(Ordering::Acquire) == expected_epoch {
                        doh_cache.record_failure(
                            net_gen,
                            policy_ver,
                            node_cache_key,
                            dns_fp,
                            cached.addr,
                            true,
                        );
                    }
                    return DnsResolutionOutcome {
                        result: Err(err),
                        transport: "doh",
                        provider_label: cached.host,
                        using_fallback: cached.is_backup,
                        fallback_reason: Some("tls_cert_error".to_string()),
                    };
                }
                Err(err) => {
                    if live_epoch.load(Ordering::Acquire) == expected_epoch {
                        let conn_refused = matches!(
                            &err,
                            TransportError::Io(io_err)
                                if io_err.kind() == std::io::ErrorKind::ConnectionRefused
                        );
                        doh_cache.record_failure(
                            net_gen,
                            policy_ver,
                            node_cache_key,
                            dns_fp,
                            cached.addr,
                            conn_refused,
                        );
                    }
                }
            }
        }
    }

    let plan = build_dns_attempt_plan(dns_cfg, fallback_dns, true);
    let mut last_err: Option<TransportError> = None;
    let mut last_fail_reason: Option<String> = None;

    let mut primary_steps = Vec::new();
    let mut backup_doh_steps = Vec::new();
    let mut trailing_steps = Vec::new();
    for step in plan {
        match step {
            DnsPlanStep::DoH {
                is_backup: true, ..
            } => backup_doh_steps.push(step),
            DnsPlanStep::PlainUdp { .. } if !backup_doh_steps.is_empty() => {
                trailing_steps.push(step)
            }
            _ => primary_steps.push(step),
        }
    }

    for step in primary_steps {
        if live_epoch.load(Ordering::Acquire) != expected_epoch {
            return DnsResolutionOutcome {
                result: Err(TransportError::Protocol(
                    "policy_or_network_changed".to_string(),
                )),
                transport: default_transport,
                provider_label: default_label,
                using_fallback: false,
                fallback_reason: Some("context_invalidated".to_string()),
            };
        }
        match step {
            DnsPlanStep::DoH {
                host,
                port,
                path,
                bootstrap_ips,
                is_backup,
                allow_system_bootstrap,
            } => {
                let addrs = resolve_bootstrap_candidates(
                    BootstrapResolveReq {
                        host: &host,
                        port,
                        bootstrap_ips: &bootstrap_ips,
                        allow_ipv6,
                        prefer_ipv4: prefer_v4,
                        timeout: per_try_timeout,
                        allow_system_bootstrap,
                    },
                    prot_ref,
                )
                .await;
                if addrs.is_empty() {
                    last_err = Some(TransportError::InvalidConfig(
                        "strict_dns_missing_bootstrap".to_string(),
                    ));
                    last_fail_reason = Some("missing_bootstrap".to_string());
                    continue;
                }
                for addr in addrs.into_iter().take(2) {
                    let (res, used_desync) = try_single_doh_endpoint(
                        DohTarget {
                            addr,
                            host: &host,
                            path: &path,
                        },
                        query,
                        tls,
                        &local_compat,
                        per_try_timeout,
                        prot_ref,
                        doh_pool.map(Arc::as_ref),
                    )
                    .await;
                    match res {
                        Ok(resp) => {
                            if live_epoch.load(Ordering::Acquire) == expected_epoch
                                && matches!(dns_cfg, DnsConfig::DoH { .. })
                            {
                                doh_cache.set(CachedDohEndpoint {
                                    net_gen,
                                    policy_ver,
                                    node_id: node_cache_key.to_string(),
                                    dns_fingerprint: dns_fp,
                                    addr,
                                    host: host.clone(),
                                    path: path.clone(),
                                    use_desync: used_desync,
                                    is_backup,
                                    consecutive_failures: 0,
                                });
                            }
                            return DnsResolutionOutcome {
                                result: Ok(resp),
                                transport: "doh",
                                provider_label: host,
                                using_fallback: is_backup,
                                fallback_reason: if is_backup {
                                    last_fail_reason
                                        .or_else(|| Some("primary_unavailable".to_string()))
                                } else {
                                    None
                                },
                            };
                        }
                        Err(err @ TransportError::TlsCert(_)) => {
                            // B06: Never downgrade protection on TLS certificate trust error.
                            return DnsResolutionOutcome {
                                result: Err(err),
                                transport: "doh",
                                provider_label: host,
                                using_fallback: is_backup,
                                fallback_reason: Some("tls_cert_error".to_string()),
                            };
                        }
                        Err(err) => {
                            last_fail_reason =
                                Some(format!("{:?}", err.failure_class()).to_ascii_lowercase());
                            last_err = Some(err);
                        }
                    }
                }
            }
            DnsPlanStep::DoT {
                host,
                port,
                bootstrap_ips,
                allow_system_bootstrap,
            } => {
                let candidates = resolve_bootstrap_candidates(
                    BootstrapResolveReq {
                        host: &host,
                        port,
                        bootstrap_ips: &bootstrap_ips,
                        allow_ipv6,
                        prefer_ipv4: prefer_v4,
                        timeout: per_try_timeout,
                        allow_system_bootstrap,
                    },
                    prot_ref,
                )
                .await;
                if candidates.is_empty() {
                    last_err = Some(TransportError::InvalidConfig(
                        "strict_dns_missing_bootstrap".to_string(),
                    ));
                    last_fail_reason = Some("missing_bootstrap".to_string());
                    continue;
                }
                for addr in candidates.into_iter().take(2) {
                    match resolve_dns_dot(addr, &host, query, tls, per_try_timeout, prot_ref).await
                    {
                        Ok(resp) => {
                            return DnsResolutionOutcome {
                                result: Ok(resp),
                                transport: "dot",
                                provider_label: host,
                                using_fallback: false,
                                fallback_reason: None,
                            };
                        }
                        Err(err @ TransportError::TlsCert(_)) => {
                            return DnsResolutionOutcome {
                                result: Err(err),
                                transport: "dot",
                                provider_label: host,
                                using_fallback: false,
                                fallback_reason: Some("tls_cert_error".to_string()),
                            };
                        }
                        Err(err) => {
                            let is_conn_refused = matches!(
                                &err,
                                TransportError::Io(io_err)
                                    if io_err.kind() == std::io::ErrorKind::ConnectionRefused
                            );
                            if !is_conn_refused {
                                let desync_timeout =
                                    per_try_timeout.min(Duration::from_millis(1000));
                                match resolve_dns_dot_desync(
                                    addr,
                                    &host,
                                    query,
                                    tls,
                                    &local_compat,
                                    desync_timeout,
                                    prot_ref,
                                )
                                .await
                                {
                                    Ok(resp) => {
                                        return DnsResolutionOutcome {
                                            result: Ok(resp),
                                            transport: "dot",
                                            provider_label: host,
                                            using_fallback: false,
                                            fallback_reason: None,
                                        };
                                    }
                                    Err(err2 @ TransportError::TlsCert(_)) => {
                                        return DnsResolutionOutcome {
                                            result: Err(err2),
                                            transport: "dot",
                                            provider_label: host,
                                            using_fallback: false,
                                            fallback_reason: Some("tls_cert_error".to_string()),
                                        };
                                    }
                                    Err(err2) => {
                                        last_fail_reason = Some(
                                            format!("{:?}", err2.failure_class())
                                                .to_ascii_lowercase(),
                                        );
                                        last_err = Some(err2);
                                    }
                                }
                            } else {
                                last_fail_reason =
                                    Some(format!("{:?}", err.failure_class()).to_ascii_lowercase());
                                last_err = Some(err);
                            }
                        }
                    }
                }
            }
            DnsPlanStep::PlainUdp { server, is_backup } => {
                match resolve_dns_udp(server, query, per_try_timeout, prot_ref).await {
                    Ok(resp) => {
                        return DnsResolutionOutcome {
                            result: Ok(resp),
                            transport: if is_backup {
                                "plain_udp_fallback"
                            } else {
                                default_transport
                            },
                            provider_label: server.ip().to_string(),
                            using_fallback: is_backup,
                            fallback_reason: if is_backup {
                                last_fail_reason
                                    .or_else(|| Some("encrypted_dns_unavailable".to_string()))
                            } else {
                                None
                            },
                        };
                    }
                    Err(err) => {
                        last_fail_reason =
                            Some(format!("{:?}", err.failure_class()).to_ascii_lowercase());
                        last_err = Some(err);
                    }
                }
            }
        }
    }

    if !backup_doh_steps.is_empty() {
        if live_epoch.load(Ordering::Acquire) != expected_epoch {
            return DnsResolutionOutcome {
                result: Err(TransportError::Protocol(
                    "policy_or_network_changed".to_string(),
                )),
                transport: default_transport,
                provider_label: default_label,
                using_fallback: false,
                fallback_reason: Some("context_invalidated".to_string()),
            };
        }
        let mut race = tokio::task::JoinSet::new();
        for bstep in backup_doh_steps {
            if let DnsPlanStep::DoH {
                host,
                port,
                path,
                bootstrap_ips,
                allow_system_bootstrap,
                ..
            } = bstep
            {
                let addrs = resolve_bootstrap_candidates(
                    BootstrapResolveReq {
                        host: &host,
                        port,
                        bootstrap_ips: &bootstrap_ips,
                        allow_ipv6,
                        prefer_ipv4: prefer_v4,
                        timeout: per_try_timeout,
                        allow_system_bootstrap,
                    },
                    prot_ref,
                )
                .await;
                let Some(addr) = addrs.into_iter().next() else {
                    last_err = Some(TransportError::InvalidConfig(
                        "strict_dns_missing_bootstrap".to_string(),
                    ));
                    last_fail_reason = Some("missing_bootstrap".to_string());
                    continue;
                };
                let q_c = query.to_vec();
                let tls_c = tls.clone();
                let lc_c = local_compat.clone();
                let prot_c = Arc::clone(protector);
                let pool_c = doh_pool.cloned();
                race.spawn(async move {
                    let (res, used_desync) = try_single_doh_endpoint(
                        DohTarget {
                            addr,
                            host: &host,
                            path: &path,
                        },
                        &q_c,
                        &tls_c,
                        &lc_c,
                        per_try_timeout,
                        prot_c.as_ref(),
                        pool_c.as_deref(),
                    )
                    .await;
                    (addr, host, path, used_desync, res)
                });
            }
        }
        let mut tls_cert_err: Option<(String, TransportError)> = None;
        while let Some(joined) = race.join_next().await {
            let Ok((addr, host, path, used_desync, res)) = joined else {
                continue;
            };
            match res {
                Ok(resp) => {
                    race.abort_all();
                    if live_epoch.load(Ordering::Acquire) == expected_epoch
                        && matches!(dns_cfg, DnsConfig::DoH { .. })
                    {
                        doh_cache.set(CachedDohEndpoint {
                            net_gen,
                            policy_ver,
                            node_id: node_cache_key.to_string(),
                            dns_fingerprint: dns_fp,
                            addr,
                            host: host.clone(),
                            path,
                            use_desync: used_desync,
                            is_backup: true,
                            consecutive_failures: 0,
                        });
                    }
                    return DnsResolutionOutcome {
                        result: Ok(resp),
                        transport: "doh",
                        provider_label: host,
                        using_fallback: true,
                        fallback_reason: last_fail_reason
                            .or_else(|| Some("primary_unavailable".to_string())),
                    };
                }
                Err(err @ TransportError::TlsCert(_)) => {
                    // B06: Record TLS cert failure and never downgrade to plain UDP.
                    tls_cert_err = Some((host, err));
                }
                Err(err) => {
                    last_fail_reason =
                        Some(format!("{:?}", err.failure_class()).to_ascii_lowercase());
                    last_err = Some(err);
                }
            }
        }
        if let Some((host, err)) = tls_cert_err {
            return DnsResolutionOutcome {
                result: Err(err),
                transport: "doh",
                provider_label: host,
                using_fallback: true,
                fallback_reason: Some("tls_cert_error".to_string()),
            };
        }
    }

    for step in trailing_steps {
        if live_epoch.load(Ordering::Acquire) != expected_epoch {
            return DnsResolutionOutcome {
                result: Err(TransportError::Protocol(
                    "policy_or_network_changed".to_string(),
                )),
                transport: default_transport,
                provider_label: default_label,
                using_fallback: false,
                fallback_reason: Some("context_invalidated".to_string()),
            };
        }
        if let DnsPlanStep::PlainUdp { server, is_backup } = step {
            match resolve_dns_udp(server, query, per_try_timeout, prot_ref).await {
                Ok(resp) => {
                    return DnsResolutionOutcome {
                        result: Ok(resp),
                        transport: if is_backup {
                            "plain_udp_fallback"
                        } else {
                            default_transport
                        },
                        provider_label: server.ip().to_string(),
                        using_fallback: is_backup,
                        fallback_reason: if is_backup {
                            last_fail_reason
                                .or_else(|| Some("encrypted_dns_unavailable".to_string()))
                        } else {
                            None
                        },
                    };
                }
                Err(err) => {
                    last_fail_reason =
                        Some(format!("{:?}", err.failure_class()).to_ascii_lowercase());
                    last_err = Some(err);
                }
            }
        }
    }

    DnsResolutionOutcome {
        result: Err(last_err.unwrap_or_else(TransportError::node_unavailable_stub)),
        transport: default_transport,
        provider_label: default_label,
        using_fallback: false,
        fallback_reason: last_fail_reason,
    }
}
