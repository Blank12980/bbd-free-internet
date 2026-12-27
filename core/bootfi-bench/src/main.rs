//! Standalone bench verification binary printing JSON pass/fail summary for S01-S13 baseline.

use bootfi_bench::{
    build_dns_packet_for, start_bench_session, tun_tcp_exchange, tun_udp_exchange, BenchServers,
};
use bootfi_model::{
    AppOwner, AppRule, AppRuleKind, KillSwitchMode, NodeConfig, NodeKind, ProfileConfig,
    QualityProfile, SecretBundle, WireGuardConfig,
};
use serde::Serialize;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

#[derive(Serialize)]
struct ScenarioReport {
    id: &'static str,
    ok: bool,
    elapsed_ms: u128,
    detail: String,
}

#[derive(Serialize)]
struct BenchSummary {
    all_passed: bool,
    scenarios: Vec<ScenarioReport>,
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(pos) = args.iter().position(|a| a == "--export-dpi-lab-jsonl") {
        let Some(out_path) = args.get(pos + 1) else {
            eprintln!("error: missing path for --export-dpi-lab-jsonl");
            std::process::exit(1);
        };
        let episodes = args
            .iter()
            .position(|a| a == "--episodes")
            .and_then(|i| args.get(i + 1))
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(16);
        match bootfi_bench::dpi_lab::export_dpi_lab_dataset_jsonl(
            std::path::Path::new(out_path),
            episodes,
        )
        .await
        {
            Ok(events) => {
                let report = serde_json::json!({
                    "ok": true,
                    "path": out_path,
                    "episodes": episodes.max(1),
                    "events": events,
                });
                println!("{report}");
                return;
            }
            Err(e) => {
                eprintln!("error: dpi_lab JSONL export failed: {e}");
                std::process::exit(1);
            }
        }
    }

    let servers = match BenchServers::start().await {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Bench server startup failed: {e}");
            std::process::exit(1);
        }
    };

    let mut profile = ProfileConfig {
        kill_switch: KillSwitchMode::Selective,
        ..Default::default()
    };
    profile.nodes.push(NodeConfig {
        id: "wg1".to_string(),
        name: "WireGuard Bench".to_string(),
        enabled: true,
        priority: 10,
        kind: NodeKind::WireGuard(WireGuardConfig {
            endpoint_host: "127.0.0.1".to_string(),
            endpoint_port: servers.wg_udp_addr.port(),
            local_ipv4: Some("10.0.0.2/32".to_string()),
            local_ipv6: None,
            peer_public_key_b64: servers.wg_peer_public_b64.clone(),
            private_key_ref: "wg_priv".to_string(),
            preshared_key_ref: None,
            allowed_ips: vec!["0.0.0.0/0".to_string()],
            keepalive_secs: None,
            mtu: 1280,
            obfuscation: None,
        }),
    });
    profile.app_rules.insert(
        "com.bench.direct".to_string(),
        AppRule {
            kind: AppRuleKind::DirectOnly,
            quality: QualityProfile::Default,
            allow_direct: true,
            allowed_nodes: Vec::new(),
            dns_override: None,
        },
    );
    profile.app_rules.insert(
        "com.bench.protected".to_string(),
        AppRule {
            kind: AppRuleKind::MandatoryTunnel,
            quality: QualityProfile::Default,
            allow_direct: false,
            allowed_nodes: vec!["wg1".to_string()],
            dns_override: None,
        },
    );
    let mut secrets = SecretBundle::default();
    secrets.insert("wg_priv", &servers.wg_client_private_b64);

    let (handle, client_tun, resolver, _events, _clock) =
        start_bench_session(&servers, profile, secrets).await;
    resolver.bind_port(
        11001,
        AppOwner::Known {
            uid: 11001,
            package_name: "com.bench.direct".to_string(),
        },
    );
    resolver.bind_port(
        11002,
        AppOwner::Known {
            uid: 11002,
            package_name: "com.bench.protected".to_string(),
        },
    );

    let mut scenarios = Vec::new();

    let t0 = Instant::now();
    let direct_tcp = SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
        servers.direct_tcp_addr.port(),
    );
    let tcp_ok = tun_tcp_exchange(
        &client_tun,
        11001,
        direct_tcp,
        b"bench_direct",
        Duration::from_secs(3),
    )
    .await
    .as_deref()
        == Ok(b"bench_direct".as_slice());
    scenarios.push(ScenarioReport {
        id: "S01_DIRECT_TCP",
        ok: tcp_ok && servers.direct_observer.has_tcp("bench_direct"),
        elapsed_ms: t0.elapsed().as_millis(),
        detail: "Direct TCP echo via DirectObserver".to_string(),
    });

    let t1 = Instant::now();
    let wg_dns = tun_udp_exchange(
        &client_tun,
        11002,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 88, 0, 2)), 53),
        &build_dns_packet_for("bench-wg.example"),
        Duration::from_secs(3),
    )
    .await
    .is_ok();
    scenarios.push(ScenarioReport {
        id: "S01_WG_DNS_ISOLATION",
        ok: wg_dns
            && servers.tunnel_observer.has_dns("bench-wg.example")
            && !servers.direct_observer.has_dns("bench-wg.example"),
        elapsed_ms: t1.elapsed().as_millis(),
        detail: "Protected DNS isolated to TunnelObserver".to_string(),
    });

    let t2 = Instant::now();
    let unk = tun_tcp_exchange(
        &client_tun,
        55555,
        direct_tcp,
        b"unknown_leak",
        Duration::from_millis(350),
    )
    .await
    .is_err();
    scenarios.push(ScenarioReport {
        id: "S13_UNKNOWN_UID_FAIL_CLOSED",
        ok: unk && !servers.direct_observer.has_tcp("unknown_leak"),
        elapsed_ms: t2.elapsed().as_millis(),
        detail: "Unknown UID blocked with zero leak".to_string(),
    });

    handle.stop(Duration::from_secs(2)).await;

    let all_passed = scenarios.iter().all(|s| s.ok);
    let summary = BenchSummary {
        all_passed,
        scenarios,
    };
    let json = serde_json::to_string_pretty(&summary).unwrap_or_else(|_| "{}".to_string());
    println!("{json}");
    if !all_passed {
        std::process::exit(1);
    }
}
