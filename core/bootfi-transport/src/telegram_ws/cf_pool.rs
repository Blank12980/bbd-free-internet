use crate::error::TransportError;
use parking_lot::Mutex;
use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

pub(super) fn is_cloudflare_anycast_ip(ip: IpAddr) -> bool {
    let IpAddr::V4(v4) = ip else {
        return false;
    };
    let val = u32::from(v4);
    let in_cidr = |base: [u8; 4], prefix: u32| -> bool {
        let mask = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
        (val & mask) == (u32::from(Ipv4Addr::from(base)) & mask)
    };
    in_cidr([104, 16, 0, 0], 12)
        || in_cidr([172, 64, 0, 0], 13)
        || in_cidr([162, 158, 0, 0], 15)
        || in_cidr([188, 114, 96, 0], 20)
        || in_cidr([198, 41, 128, 0], 17)
        || in_cidr([141, 101, 64, 0], 18)
}

/// Well-known Cloudflare Anycast edge IPv4 endpoints supporting HTTP/80 and TLS/443 fronting.
pub const CLOUDFLARE_ANYCAST_EDGE_IPS: [IpAddr; 5] = [
    IpAddr::V4(Ipv4Addr::new(162, 159, 136, 232)),
    IpAddr::V4(Ipv4Addr::new(162, 159, 135, 42)),
    IpAddr::V4(Ipv4Addr::new(104, 16, 132, 229)),
    IpAddr::V4(Ipv4Addr::new(104, 17, 148, 22)),
    IpAddr::V4(Ipv4Addr::new(172, 64, 155, 209)),
];

pub(super) const BUILTIN_SHIFTED_CF_DOMAINS: [&str; 20] = [
    "virkgj.com",
    "vmmzovy.com",
    "mkuosckvso.com",
    "zaewayzmplad.com",
    "twdmbzcm.com",
    "awzwsldi.com",
    "clngqrflngqin.com",
    "tjacxbqtj.com",
    "bxaxtxmrw.com",
    "dmohrsgmohcrwb.com",
    "vwbmtmoi.com",
    "khgrre.com",
    "ulihssf.com",
    "tmhqsdqmfpmk.com",
    "xwuwoqbm.com",
    "orgcnunpj.com",
    "zhkuldz.com",
    "zypoljnslxa.com",
    "efabnxaowuzs.com",
    "zaftuzsftqdq.com",
];

/// Decodes a Caesar-shifted `.com` token into its `.co.uk` Cloudflare proxy domain.
pub fn decode_shifted_cf_domain(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() <= 4 || !trimmed.to_ascii_lowercase().ends_with(".com") {
        return trimmed.to_string();
    }
    let prefix = &trimmed[..trimmed.len() - 4];
    let shift = prefix.bytes().filter(|b| b.is_ascii_alphabetic()).count();
    let mut out = String::with_capacity(prefix.len() + 6);
    for b in prefix.bytes() {
        if b.is_ascii_lowercase() {
            let off = ((b - b'a') as usize + 26 - (shift % 26)) % 26;
            out.push((b'a' + off as u8) as char);
        } else if b.is_ascii_uppercase() {
            let off = ((b - b'A') as usize + 26 - (shift % 26)) % 26;
            out.push((b'A' + off as u8) as char);
        } else {
            out.push(b as char);
        }
    }
    out.push_str(".co.uk");
    out
}

/// Normalizes and validates a Cloudflare proxy base domain (rejecting URLs, IP literals, and Telegram hosts).
pub fn normalize_cf_proxy_domain(raw: &str) -> Option<String> {
    let mut s = raw.trim().to_ascii_lowercase();
    if s.is_empty()
        || s.bytes()
            .any(|b| b.is_ascii_whitespace() || !(0x20..=0x7e).contains(&b))
    {
        return None;
    }
    if let Some(rest) = s.strip_prefix("https://") {
        s = rest.to_string();
    } else if let Some(rest) = s.strip_prefix("http://") {
        s = rest.to_string();
    } else if s.contains("://") {
        return None;
    }
    s = s
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .trim_end_matches('.')
        .to_string();
    if s.is_empty()
        || s.len() > 253
        || s.contains(':')
        || s.contains('@')
        || s.parse::<IpAddr>().is_ok()
        || s == "web.telegram.org"
        || s.ends_with(".web.telegram.org")
    {
        return None;
    }
    let labels: Vec<&str> = s.split('.').collect();
    if labels.len() < 2 {
        return None;
    }
    if labels.iter().all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    }) {
        Some(s)
    } else {
        None
    }
}

/// Returns the ordered built-in Cloudflare proxy domains for zero-config mobile fallback.
pub fn builtin_cf_proxy_domains() -> Vec<String> {
    let mut out = Vec::with_capacity(BUILTIN_SHIFTED_CF_DOMAINS.len());
    for token in BUILTIN_SHIFTED_CF_DOMAINS {
        if let Some(norm) = normalize_cf_proxy_domain(&decode_shifted_cf_domain(token)) {
            if !out.contains(&norm) {
                out.push(norm);
            }
        }
    }
    out
}

/// Formats the `Host:` header for a DC-specific Cloudflare proxy WebSocket endpoint (`kws{dc}.{domain}`, never `-1`).
pub fn cf_proxy_host(dc_id: u8, base_domain: &str) -> String {
    let effective_dc = if (1..=5).contains(&dc_id) { dc_id } else { 2 };
    format!("kws{effective_dc}.{base_domain}")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CfFailureKind {
    Dns,
    RateLimit429,
    Forbidden403,
    Server5xx,
    Timeout,
    Tls,
    WebSocket,
}

/// Classifies a transport failure on a Cloudflare proxy domain for cooldown scheduling.
pub fn classify_cf_failure(err: &TransportError) -> CfFailureKind {
    match err {
        TransportError::Timeout(_) => CfFailureKind::Timeout,
        TransportError::TlsCert(_) => CfFailureKind::Tls,
        TransportError::Protocol(msg) => {
            if msg.contains("HTTP 429") {
                CfFailureKind::RateLimit429
            } else if msg.contains("HTTP 403") {
                CfFailureKind::Forbidden403
            } else if msg.contains("HTTP 5") {
                CfFailureKind::Server5xx
            } else if msg.contains("TLS") {
                CfFailureKind::Tls
            } else {
                CfFailureKind::WebSocket
            }
        }
        TransportError::Io(io_err) => {
            if io_err.kind() == io::ErrorKind::TimedOut {
                CfFailureKind::Timeout
            } else {
                let s = io_err.to_string().to_ascii_lowercase();
                if s.contains("dns") || s.contains("resolve") || s.contains("lookup") {
                    CfFailureKind::Dns
                } else {
                    CfFailureKind::WebSocket
                }
            }
        }
        _ => CfFailureKind::WebSocket,
    }
}

#[derive(Debug, Default, Clone)]
pub(super) struct CfDomainHealth {
    pub(super) success_count: u32,
    pub(super) failure_count: u32,
    pub(super) consecutive_failures: u32,
    pub(super) last_latency_ms: u32,
    pub(super) last_success_at: Option<Instant>,
    pub(super) last_failure_at: Option<Instant>,
    pub(super) cooldown_until: Option<Instant>,
}

impl CfDomainHealth {
    pub(super) fn cooldown_secs(kind: CfFailureKind, consecutive: u32) -> u64 {
        let progressive = match consecutive {
            0..=1 => 30,
            2 => 120,
            _ => 300,
        };
        match kind {
            CfFailureKind::Forbidden403 => progressive.max(600),
            CfFailureKind::RateLimit429 => progressive.max(300),
            CfFailureKind::Server5xx | CfFailureKind::Dns => progressive.max(120),
            CfFailureKind::Timeout | CfFailureKind::Tls | CfFailureKind::WebSocket => progressive,
        }
    }

    pub(super) fn score(&self, now: Instant) -> i32 {
        let mut score: i32 = 100;
        score += (self.success_count.min(3) as i32) * 4;
        if let Some(last_fail) = self.last_failure_at {
            if now >= last_fail {
                let age_secs = now.duration_since(last_fail).as_secs();
                let raw_pen = (self.failure_count.min(5) as i32) * 4
                    + (self.consecutive_failures.min(5) as i32) * 12;
                let decayed = if age_secs <= 10 * 60 {
                    raw_pen
                } else if age_secs <= 60 * 60 {
                    raw_pen / 2
                } else if age_secs <= 6 * 60 * 60 {
                    raw_pen / 4
                } else {
                    0
                };
                score -= decayed;
            }
        }
        if self.last_latency_ms > 0 {
            score -= (self.last_latency_ms / 250).min(12) as i32;
        }
        if let Some(last_ok) = self.last_success_at {
            if self.last_failure_at.is_none_or(|lf| last_ok >= lf) && now >= last_ok {
                let age = now.duration_since(last_ok).as_secs();
                if age <= 5 * 60 {
                    score += 30;
                } else if age <= 30 * 60 {
                    score += 15;
                } else if age <= 2 * 60 * 60 {
                    score += 5;
                }
            }
        }
        score
    }
}

/// Thread-safe health, rotation, and cooldown pool for Cloudflare Proxy WebSocket domains per DC.
pub struct CfProxyPool {
    builtin: Vec<String>,
    state: Mutex<CfProxyPoolInner>,
}

#[derive(Default)]
pub(super) struct CfProxyPoolInner {
    pub(super) health: HashMap<(u8, String), CfDomainHealth>,
    pub(super) cursor: usize,
}

impl Default for CfProxyPool {
    fn default() -> Self {
        Self::new()
    }
}

impl CfProxyPool {
    pub fn new() -> Self {
        Self {
            builtin: builtin_cf_proxy_domains(),
            state: Mutex::new(CfProxyPoolInner::default()),
        }
    }

    pub fn select_candidates(&self, dc_id: u8, manual_domains: &[String]) -> Vec<(String, bool)> {
        let now = Instant::now();
        let mut inner = self.state.lock();
        let mut manual_norm = Vec::new();
        for raw in manual_domains {
            if let Some(norm) = normalize_cf_proxy_domain(raw) {
                if !manual_norm.contains(&norm) {
                    manual_norm.push(norm);
                }
            }
        }

        let start = if self.builtin.is_empty() {
            0
        } else {
            inner.cursor % self.builtin.len()
        };
        if !self.builtin.is_empty() {
            inner.cursor = (inner.cursor + 1) % self.builtin.len();
        }

        let mut ready: Vec<(bool, i32, String)> = Vec::new();
        let mut cooling: Vec<(Instant, bool, String)> = Vec::new();
        let mut seen = HashSet::new();

        for dom in &manual_norm {
            seen.insert(dom.clone());
            let h = inner.health.get(&(dc_id, dom.clone()));
            if let Some(until) = h.and_then(|st| st.cooldown_until).filter(|&u| now < u) {
                cooling.push((until, true, dom.clone()));
            } else {
                let s = h.map(|st| st.score(now)).unwrap_or(100);
                ready.push((true, s, dom.clone()));
            }
        }

        if !self.builtin.is_empty() {
            for offset in 0..self.builtin.len() {
                let dom = &self.builtin[(start + offset) % self.builtin.len()];
                if !seen.insert(dom.clone()) {
                    continue;
                }
                let h = inner.health.get(&(dc_id, dom.clone()));
                if let Some(until) = h.and_then(|st| st.cooldown_until).filter(|&u| now < u) {
                    cooling.push((until, false, dom.clone()));
                } else {
                    let s = h.map(|st| st.score(now)).unwrap_or(100);
                    ready.push((false, s, dom.clone()));
                }
            }
        }

        // Preserve insertion order within equal scores while prioritizing manual, then highest score.
        let mut manual_ready: Vec<String> = Vec::new();
        let mut builtin_ready: Vec<(i32, usize, String)> = Vec::new();
        for (idx, (is_manual, score, dom)) in ready.into_iter().enumerate() {
            if is_manual {
                manual_ready.push(dom);
            } else {
                builtin_ready.push((score, idx, dom));
            }
        }
        builtin_ready.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

        let mut out: Vec<(String, bool)> = manual_ready.into_iter().map(|d| (d, true)).collect();
        out.extend(builtin_ready.into_iter().map(|(_, _, d)| (d, false)));

        if out.is_empty() && !cooling.is_empty() {
            cooling.sort_by_key(|(until, is_manual, _)| (!*is_manual, *until));
            for (_, is_manual, dom) in cooling.into_iter().take(2) {
                out.push((dom, is_manual));
            }
        }
        out
    }

    pub fn record_success(&self, dc_id: u8, domain: &str, latency_ms: u32) {
        let Some(norm) = normalize_cf_proxy_domain(domain) else {
            return;
        };
        let mut inner = self.state.lock();
        if inner.health.len() > 256 {
            let now = Instant::now();
            inner
                .health
                .retain(|_, st| st.cooldown_until.is_some_and(|u| now < u) || st.success_count > 0);
        }
        let entry = inner.health.entry((dc_id, norm)).or_default();
        entry.success_count = entry.success_count.saturating_add(1);
        entry.consecutive_failures = 0;
        entry.cooldown_until = None;
        entry.last_success_at = Some(Instant::now());
        if latency_ms > 0 {
            entry.last_latency_ms = latency_ms;
        }
    }

    pub fn record_failure(&self, dc_id: u8, domain: &str, kind: CfFailureKind) {
        let Some(norm) = normalize_cf_proxy_domain(domain) else {
            return;
        };
        let now = Instant::now();
        let mut inner = self.state.lock();
        if inner.health.len() > 256 {
            inner
                .health
                .retain(|_, st| st.cooldown_until.is_some_and(|u| now < u) || st.success_count > 0);
        }
        let entry = inner.health.entry((dc_id, norm)).or_default();
        if entry.cooldown_until.is_some_and(|u| now < u) {
            return;
        }
        entry.failure_count = entry.failure_count.saturating_add(1);
        entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
        entry.last_failure_at = Some(now);
        let secs = CfDomainHealth::cooldown_secs(kind, entry.consecutive_failures);
        entry.cooldown_until = Some(now + Duration::from_secs(secs));
    }

    pub fn clear(&self) {
        let mut inner = self.state.lock();
        inner.health.clear();
        inner.cursor = 0;
    }

    #[cfg(test)]
    pub(crate) fn is_cooling_down(&self, dc_id: u8, domain: &str) -> bool {
        let Some(norm) = normalize_cf_proxy_domain(domain) else {
            return false;
        };
        let now = Instant::now();
        self.state
            .lock()
            .health
            .get(&(dc_id, norm))
            .and_then(|st| st.cooldown_until)
            .is_some_and(|u| now < u)
    }
}

pub(super) static GLOBAL_CF_PROXY_POOL: OnceLock<CfProxyPool> = OnceLock::new();

pub fn global_cf_proxy_pool() -> &'static CfProxyPool {
    GLOBAL_CF_PROXY_POOL.get_or_init(CfProxyPool::new)
}
