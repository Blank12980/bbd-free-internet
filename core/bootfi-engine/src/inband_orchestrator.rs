//! In-band per-host failure detector and `BootFI-Nano` top-K circular failover orchestrator.
//!
//! Inspired by `zapret2`'s `zapret-auto.lua` (`circular` + `standard_failure_detector` +
//! `automate_host_record`), adapted for BootFI's non-root userspace engine and embedded
//! `BootFI-Nano` int8 inference model.
//!
//! On the first in-band failure for a host (`RST`, retransmission burst, HTTP DPI redirect,
//! 16 KiB TCP stall, connect timeout, or handshake EOF), the orchestrator runs
//! `infer_bootfi_nano` to obtain a ranked top-K list of valid `StrategyIr` candidates and
//! advances `nstrategy` circularly on subsequent failures so the very next connection tries
//! the next strategy without waiting for a full background AutoTune cycle.

use bootfi_model::{
    infer_bootfi_nano, IrProtocolContext, NanoSessionFeatures, RuntimeCaps, StrategyIr,
};
use parking_lot::Mutex;
use std::collections::HashMap;

const MAX_HOST_ENTRIES: usize = 512;
const HOST_ENTRY_TTL_MS: u64 = 15 * 60 * 1_000;
const TOP_K_CANDIDATES: usize = 6;

/// Live in-band failure signal observed on a user flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InBandFailureSignal {
    IncomingRst,
    TcpRetransmitBurst,
    HttpDpiRedirect,
    TcpStall16k,
    ConnectTimeout,
    HandshakeTimeout,
    HandshakeEof,
}

/// Lightweight network/flow context supplied when recording a failure.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct InBandContext {
    pub is_cellular: bool,
    pub is_ipv6: bool,
    pub mtu: u16,
    pub protocol: IrProtocolContext,
    pub syn_rtt_ms: f32,
    pub fail_or_ttfb_ms: f32,
    pub tcp_retrans: u32,
    pub bytes_recv: u64,
    /// Stage 3.4: Actual ClientHello byte length observed on the flow.
    pub ch_bytes: u16,
    /// Stage 3.4: Whether the ClientHello carries post-quantum key_share or ECH.
    pub has_pq_or_ech: bool,
}

impl Default for InBandContext {
    fn default() -> Self {
        Self {
            is_cellular: false,
            is_ipv6: false,
            mtu: 1500,
            protocol: IrProtocolContext::Tls,
            syn_rtt_ms: 25.0,
            fail_or_ttfb_ms: 120.0,
            tcp_retrans: 0,
            bytes_recv: 0,
            ch_bytes: 517,
            has_pq_or_ech: false,
        }
    }
}

/// Detects whether a TLS ClientHello carries post-quantum `X25519MLKEM768` (`0x11ec` / `0x6399`)
/// or Encrypted Client Hello (`0xfe0d`) extensions, or is browser-sized (> 900 bytes).
pub fn detect_pq_or_ech_in_client_hello(initial: &[u8]) -> bool {
    if initial.len() < 43 || initial[0] != 0x16 {
        return false;
    }
    if initial.len() > 900 {
        return true;
    }
    initial
        .windows(2)
        .any(|w| w == [0xfe, 0x0d] || w == [0x11, 0xec] || w == [0x63, 0x99])
}

/// Active per-host strategy selection returned to the session data path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveHostStrategy {
    pub strategy_ir: StrategyIr,
    pub canonical_ir: String,
    pub legacy_name: String,
    pub strategy_index: usize,
    pub attempt_index: u8,
}

#[derive(Debug, Clone)]
struct HostOrchestratorEntry {
    candidates: Vec<(String, String, StrategyIr)>,
    nstrategy: usize,
    fail_streak: u8,
    success_streak: u8,
    last_updated_ms: u64,
}

/// Thread-safe bounded per-host in-band strategy orchestrator backed by `BootFI-Nano`.
#[derive(Debug, Default)]
pub struct InBandOrchestrator {
    hosts: Mutex<HashMap<(String, IrProtocolContext), HostOrchestratorEntry>>,
}

impl InBandOrchestrator {
    pub fn new() -> Self {
        Self {
            hosts: Mutex::new(HashMap::new()),
        }
    }

    /// Returns the currently pinned TLS `StrategyIr` for `host` (if any failover has occurred).
    pub fn active_strategy(&self, host: &str, now_ms: u64) -> Option<ActiveHostStrategy> {
        self.active_strategy_for(host, IrProtocolContext::Tls, now_ms)
    }

    /// Returns the currently pinned `StrategyIr` for `(host, protocol)` (if any failover has occurred).
    pub fn active_strategy_for(
        &self,
        host: &str,
        protocol: IrProtocolContext,
        now_ms: u64,
    ) -> Option<ActiveHostStrategy> {
        let key = (normalize_host_key(host)?, protocol);
        let mut map = self.hosts.lock();
        let entry = map.get(&key)?;
        if now_ms.saturating_sub(entry.last_updated_ms) > HOST_ENTRY_TTL_MS {
            map.remove(&key);
            return None;
        }
        let (legacy_name, canonical_ir, ir) = entry.candidates.get(entry.nstrategy)?;
        Some(ActiveHostStrategy {
            strategy_ir: ir.clone(),
            canonical_ir: canonical_ir.clone(),
            legacy_name: legacy_name.clone(),
            strategy_index: entry.nstrategy,
            attempt_index: entry.fail_streak,
        })
    }

    /// Records an in-band failure for `(host, ctx.protocol)` and immediately advances to the next
    /// `BootFI-Nano` top-K candidate (circularly). Returns the newly selected strategy.
    pub fn record_failure(
        &self,
        host: &str,
        signal: InBandFailureSignal,
        ctx: InBandContext,
        now_ms: u64,
    ) -> Option<ActiveHostStrategy> {
        self.record_failure_of(host, signal, None, ctx, now_ms)
    }

    /// Stage 1.3 attributed failure recording: advances Nano's circular pointer ONLY when
    /// `failed_strategy` matches the currently pinned Nano strategy (or when `failed_strategy` is
    /// `None`), preventing unrelated loser attempts in a race from silently skipping Nano's choice.
    pub fn record_failure_of(
        &self,
        host: &str,
        signal: InBandFailureSignal,
        failed_strategy: Option<&str>,
        ctx: InBandContext,
        now_ms: u64,
    ) -> Option<ActiveHostStrategy> {
        let key = (normalize_host_key(host)?, ctx.protocol);
        let mut map = self.hosts.lock();

        if let Some(entry) = map.get_mut(&key) {
            if now_ms.saturating_sub(entry.last_updated_ms) <= HOST_ENTRY_TTL_MS
                && !entry.candidates.is_empty()
            {
                let matches_pinned = failed_strategy.is_none_or(|name| {
                    let pinned = entry.candidates[entry.nstrategy].0.as_str();
                    pinned.eq_ignore_ascii_case(name.trim())
                });
                if !matches_pinned {
                    let (legacy_name, canonical_ir, ir) = &entry.candidates[entry.nstrategy];
                    return Some(ActiveHostStrategy {
                        strategy_ir: ir.clone(),
                        canonical_ir: canonical_ir.clone(),
                        legacy_name: legacy_name.clone(),
                        strategy_index: entry.nstrategy,
                        attempt_index: entry.fail_streak,
                    });
                }
                entry.fail_streak = entry.fail_streak.saturating_add(1);
                entry.success_streak = 0;
                entry.nstrategy = (entry.nstrategy + 1) % entry.candidates.len();
                entry.last_updated_ms = now_ms;
                let (legacy_name, canonical_ir, ir) = &entry.candidates[entry.nstrategy];
                return Some(ActiveHostStrategy {
                    strategy_ir: ir.clone(),
                    canonical_ir: canonical_ir.clone(),
                    legacy_name: legacy_name.clone(),
                    strategy_index: entry.nstrategy,
                    attempt_index: entry.fail_streak,
                });
            }
        }

        // Evict expired or oldest entry if at capacity.
        if map.len() >= MAX_HOST_ENTRIES {
            map.retain(|_, v| now_ms.saturating_sub(v.last_updated_ms) <= HOST_ENTRY_TTL_MS);
            if map.len() >= MAX_HOST_ENTRIES {
                if let Some(oldest_key) = map
                    .iter()
                    .min_by_key(|(_, v)| v.last_updated_ms)
                    .map(|(k, _)| k.clone())
                {
                    map.remove(&oldest_key);
                }
            }
        }

        let features = build_nano_features(signal, ctx);
        let pred = infer_bootfi_nano(
            &features,
            RuntimeCaps::ANDROID_NON_ROOT,
            TOP_K_CANDIDATES + 1,
        );
        let mut candidates: Vec<(String, String, StrategyIr)> = pred
            .top_strategies
            .into_iter()
            .filter(|c| c.strategy_ir != "v1:1000") // skip direct_noop on failure
            .filter_map(|c| {
                StrategyIr::from_canonical_str(&c.strategy_ir)
                    .ok()
                    .map(|ir| (c.legacy_name, c.strategy_ir, ir))
            })
            .take(TOP_K_CANDIDATES)
            .collect();

        if candidates.is_empty() {
            // Safe deterministic fallback if all top-K slots were noop.
            if let Ok(ir) = StrategyIr::from_canonical_str("v1:1121100200") {
                candidates.push(("raw_split_sni".to_string(), "v1:1121100200".to_string(), ir));
            }
        }
        let first = candidates.first()?.clone();
        map.insert(
            key,
            HostOrchestratorEntry {
                candidates,
                nstrategy: 0,
                fail_streak: 1,
                success_streak: 0,
                last_updated_ms: now_ms,
            },
        );
        Some(ActiveHostStrategy {
            strategy_ir: first.2,
            canonical_ir: first.1,
            legacy_name: first.0,
            strategy_index: 0,
            attempt_index: 1,
        })
    }

    /// Pins the currently active TLS strategy on live connection success and resets `fail_streak`.
    pub fn record_success(&self, host: &str, now_ms: u64) {
        self.record_success_for(host, IrProtocolContext::Tls, now_ms);
    }

    /// Pins the currently active strategy for `(host, protocol)` on live connection success and resets `fail_streak`.
    pub fn record_success_for(&self, host: &str, protocol: IrProtocolContext, now_ms: u64) {
        self.record_success_of(host, protocol, None, now_ms);
    }

    /// Stage 1.3 attributed success recording: pins `winning_strategy` if it appears in Nano's
    /// top-K candidates, or removes Nano's override when a strategy outside top-K actually won
    /// (preventing Nano from re-promoting a broken strategy over a real winner).
    pub fn record_success_of(
        &self,
        host: &str,
        protocol: IrProtocolContext,
        winning_strategy: Option<&str>,
        now_ms: u64,
    ) {
        let Some(host_key) = normalize_host_key(host) else {
            return;
        };
        let key = (host_key, protocol);
        let mut map = self.hosts.lock();
        if let Some(entry) = map.get_mut(&key) {
            if let Some(winner) = winning_strategy.map(str::trim).filter(|s| !s.is_empty()) {
                if let Some(pos) = entry
                    .candidates
                    .iter()
                    .position(|(name, _, _)| name.eq_ignore_ascii_case(winner))
                {
                    entry.nstrategy = pos;
                    entry.fail_streak = 0;
                    entry.success_streak = entry.success_streak.saturating_add(1);
                    entry.last_updated_ms = now_ms;
                } else {
                    map.remove(&key);
                }
            } else {
                entry.fail_streak = 0;
                entry.success_streak = entry.success_streak.saturating_add(1);
                entry.last_updated_ms = now_ms;
            }
        }
    }

    /// Clears all per-host failover state (called on network generation or policy change).
    pub fn clear(&self) {
        self.hosts.lock().clear();
    }

    /// Number of tracked hosts (diagnostics/metrics).
    pub fn tracked_host_count(&self) -> usize {
        self.hosts.lock().len()
    }
}

/// Detects common ISP/DPI HTTP 301/302/303/307/308 block-page redirects (`zapret-auto.lua` `is_dpi_redirect`).
pub fn is_dpi_http_redirect(response: &[u8], expected_host: Option<&str>) -> bool {
    let capped = &response[..response.len().min(2048)];
    let header_end = capped
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .or_else(|| capped.windows(2).position(|w| w == b"\n\n"))
        .unwrap_or(capped.len());
    let text = String::from_utf8_lossy(&capped[..header_end]);
    let mut lines = text.lines();
    let Some(status) = lines.next() else {
        return false;
    };
    let status_code = status.split_whitespace().nth(1);
    let is_3xx = status.starts_with("HTTP/1.")
        && matches!(status_code, Some("301" | "302" | "303" | "307" | "308"));
    if !is_3xx {
        return false;
    }
    let Some(loc_line) =
        lines.find(|l| l.len() >= 9 && l.as_bytes()[..9].eq_ignore_ascii_case(b"location:"))
    else {
        return false;
    };
    let loc = loc_line[9..].trim().to_ascii_lowercase();
    if loc.is_empty() || (loc.starts_with('/') && !loc.starts_with("//")) {
        return false;
    }
    let exp_norm = expected_host
        .map(|e| e.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|e| !e.is_empty());
    let (scheme_is_http, redir_host_opt) = if let Some(rest) = loc.strip_prefix("http://") {
        (true, extract_redirect_authority_host(rest))
    } else if let Some(rest) = loc.strip_prefix("https://") {
        (false, extract_redirect_authority_host(rest))
    } else if let Some(rest) = loc.strip_prefix("//") {
        (false, extract_redirect_authority_host(rest))
    } else {
        (false, None)
    };
    let same_origin = match (redir_host_opt.as_deref(), exp_norm.as_deref()) {
        (Some(rh), Some(exp)) => rh == exp || rh.ends_with(&format!(".{exp}")),
        _ => false,
    };
    // Check well-known ISP block-page URL markers only on cross-origin redirects (or unknown host).
    const BLOCK_MARKERS: [&str; 6] = [
        "warning.rt.ru",
        "block.",
        "blocked",
        "forbidden",
        "zapret",
        "eais",
    ];
    if !same_origin && BLOCK_MARKERS.iter().any(|m| loc.contains(m)) {
        return true;
    }
    // If redirected to an unrelated plain HTTP host different from expected_host.
    if scheme_is_http {
        if let (Some(redir_host), Some(exp_norm)) = (redir_host_opt.as_deref(), exp_norm.as_deref())
        {
            if !redir_host.is_empty() && !same_origin {
                let _ = exp_norm;
                return true;
            }
        }
    }
    false
}

fn extract_redirect_authority_host(after_scheme: &str) -> Option<String> {
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    let host = if let Some(rest) = host_port.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    let cleaned = host.trim().trim_end_matches('.').to_ascii_lowercase();
    (!cleaned.is_empty()).then_some(cleaned)
}

fn normalize_host_key(host: &str) -> Option<String> {
    let trimmed = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

fn build_nano_features(signal: InBandFailureSignal, ctx: InBandContext) -> NanoSessionFeatures {
    NanoSessionFeatures {
        is_cellular: ctx.is_cellular,
        is_ipv6: ctx.is_ipv6,
        mtu: ctx.mtu,
        protocol: ctx.protocol,
        ch_bytes: ctx.ch_bytes,
        has_pq_or_ech: ctx.has_pq_or_ech,
        syn_ok: !matches!(signal, InBandFailureSignal::ConnectTimeout),
        syn_rtt_ms: ctx.syn_rtt_ms,
        fail_or_ttfb_ms: ctx.fail_or_ttfb_ms,
        fail_is_rst: matches!(signal, InBandFailureSignal::IncomingRst),
        fail_is_timeout: matches!(
            signal,
            InBandFailureSignal::ConnectTimeout | InBandFailureSignal::HandshakeTimeout
        ),
        fail_is_eof: matches!(signal, InBandFailureSignal::HandshakeEof),
        fail_is_stall_16k: matches!(signal, InBandFailureSignal::TcpStall16k),
        fail_is_geo_403: false,
        fail_is_429_5xx: false,
        dns_hijacked: false,
        bytes_recv: ctx.bytes_recv,
        tcp_retrans: if matches!(signal, InBandFailureSignal::TcpRetransmitBurst) {
            ctx.tcp_retrans.max(3)
        } else {
            ctx.tcp_retrans
        },
        diff_neutral_ok_target_fail: true,
        diff_domestic_ok_foreign_fail: false,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn circular_failover_advances_through_nano_top_k_and_pins_on_success() {
        let orch = InBandOrchestrator::new();
        assert!(orch.active_strategy("youtube.com", 1000).is_none());

        let first = orch
            .record_failure(
                "YouTube.com",
                InBandFailureSignal::IncomingRst,
                InBandContext::default(),
                1000,
            )
            .expect("first strategy");
        assert_eq!(first.strategy_index, 0);
        assert_eq!(first.attempt_index, 1);
        assert_ne!(first.canonical_ir, "v1:1000");

        let second = orch
            .record_failure(
                "youtube.com",
                InBandFailureSignal::IncomingRst,
                InBandContext::default(),
                2000,
            )
            .expect("second strategy");
        assert_eq!(second.strategy_index, 1);
        assert_eq!(second.attempt_index, 2);
        assert_ne!(second.canonical_ir, first.canonical_ir);

        // Pin on success -> fail streak resets, active strategy remains `second`.
        orch.record_success("youtube.com", 3000);
        let pinned = orch
            .active_strategy("youtube.com", 4000)
            .expect("pinned strategy");
        assert_eq!(pinned.canonical_ir, second.canonical_ir);
        assert_eq!(pinned.attempt_index, 0);

        // Clear on network change.
        orch.clear();
        assert_eq!(orch.tracked_host_count(), 0);
        assert!(orch.active_strategy("youtube.com", 5000).is_none());
    }

    #[test]
    fn detects_dpi_http_redirects_without_false_positives() {
        let dpi_resp = b"HTTP/1.1 302 Found\r\nLocation: http://warning.rt.ru/?id=123\r\n\r\n";
        assert!(is_dpi_http_redirect(dpi_resp, Some("example.com")));

        let legit_https =
            b"HTTP/1.1 301 Moved Permanently\r\nLocation: https://example.com/\r\n\r\n";
        assert!(!is_dpi_http_redirect(legit_https, Some("example.com")));

        let legit_rel = b"HTTP/1.1 302 Found\r\nLocation: /login\r\n\r\n";
        assert!(!is_dpi_http_redirect(legit_rel, Some("example.com")));

        // Status 200 containing "302" in reason phrase must NOT trigger redirect.
        let fake_200 = b"HTTP/1.1 200 OK 302\r\nLocation: http://warning.rt.ru/\r\n\r\n";
        assert!(!is_dpi_http_redirect(fake_200, Some("example.com")));

        // 303 and 308 redirects to block host are detected, even with non-UTF-8 Windows-1251 body.
        let mut win1251_303 =
            b"HTTP/1.1 303 See Other\r\nLocation: http://blocked.isp.example/\r\n\r\n".to_vec();
        win1251_303.extend_from_slice(&[0xC1, 0xEB, 0xEE, 0xEA]);
        assert!(is_dpi_http_redirect(&win1251_303, Some("example.com")));

        let redir_308 =
            b"HTTP/1.1 308 Permanent Redirect\r\nLocation: http://other.isp.example/\r\n\r\n";
        assert!(is_dpi_http_redirect(redir_308, Some("example.com")));
    }

    #[test]
    fn isolates_protocols_per_host_and_distinguishes_handshake_timeout() {
        let orch = InBandOrchestrator::new();
        let tls_first = orch
            .record_failure(
                "example.com",
                InBandFailureSignal::HandshakeTimeout,
                InBandContext {
                    protocol: IrProtocolContext::Tls,
                    ..Default::default()
                },
                1000,
            )
            .expect("tls strategy");
        let http_first = orch
            .record_failure(
                "example.com",
                InBandFailureSignal::HttpDpiRedirect,
                InBandContext {
                    protocol: IrProtocolContext::Http,
                    ..Default::default()
                },
                1100,
            )
            .expect("http strategy");
        assert_eq!(
            orch.active_strategy_for("example.com", IrProtocolContext::Tls, 1200)
                .map(|s| s.canonical_ir),
            Some(tls_first.canonical_ir.clone())
        );
        assert_eq!(
            orch.active_strategy_for("example.com", IrProtocolContext::Http, 1200)
                .map(|s| s.canonical_ir),
            Some(http_first.canonical_ir.clone())
        );
        orch.record_success_for("example.com", IrProtocolContext::Http, 1300);
        assert_eq!(
            orch.active_strategy_for("example.com", IrProtocolContext::Tls, 1300)
                .map(|s| s.attempt_index),
            Some(1)
        );
        assert_eq!(
            orch.active_strategy_for("example.com", IrProtocolContext::Http, 1300)
                .map(|s| s.attempt_index),
            Some(0)
        );

        let feat = build_nano_features(
            InBandFailureSignal::HandshakeTimeout,
            InBandContext::default(),
        );
        assert!(feat.syn_ok);
        assert!(feat.fail_is_timeout);
        let connect_feat = build_nano_features(
            InBandFailureSignal::ConnectTimeout,
            InBandContext::default(),
        );
        assert!(!connect_feat.syn_ok);
        assert!(connect_feat.fail_is_timeout);
    }

    #[test]
    fn redirect_helpers_host_normalization_and_all_failure_signals() {
        assert_eq!(
            normalize_host_key("  EXAMPLE.COM. "),
            Some("example.com".to_string())
        );
        assert_eq!(normalize_host_key("  . "), None);
        assert_eq!(
            extract_redirect_authority_host("User@Block.Example.NET:8443/warn?id=1"),
            Some("block.example.net".to_string())
        );
        assert_eq!(
            extract_redirect_authority_host("[2001:db8::1]:8080/blocked"),
            Some("2001:db8::1".to_string())
        );
        assert_eq!(extract_redirect_authority_host("/relative"), None);
        assert!(!is_dpi_http_redirect(b"not http", Some("example.com")));
        assert!(!is_dpi_http_redirect(
            b"HTTP/1.1 302 Found\r\nLocation: http://sub.example.com/ok\r\n\r\n",
            Some("example.com")
        ));

        let signals = [
            InBandFailureSignal::IncomingRst,
            InBandFailureSignal::ConnectTimeout,
            InBandFailureSignal::HandshakeTimeout,
            InBandFailureSignal::HandshakeEof,
            InBandFailureSignal::TcpStall16k,
            InBandFailureSignal::TcpRetransmitBurst,
            InBandFailureSignal::HttpDpiRedirect,
        ];
        for sig in signals {
            let f = build_nano_features(sig, InBandContext::default());
            assert!(f.diff_neutral_ok_target_fail);
        }

        let orch = InBandOrchestrator::new();
        assert!(orch
            .record_failure(
                "",
                InBandFailureSignal::IncomingRst,
                InBandContext::default(),
                1
            )
            .is_none());
        let _ = orch.record_failure(
            "stall.example",
            InBandFailureSignal::TcpStall16k,
            InBandContext {
                is_cellular: true,
                bytes_recv: 16_384,
                ..Default::default()
            },
            100,
        );
        assert_eq!(orch.tracked_host_count(), 1);
    }
}
