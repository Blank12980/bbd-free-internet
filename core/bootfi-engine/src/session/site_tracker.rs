use bootfi_policy::normalize_domain;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};

pub const MAX_ENTRIES: usize = 512;
pub const VISIT_COOLDOWN_MS: u64 = 15_000;
const MAX_ACTIVE_GAP_MS: u64 = 120_000;

const TWO_PART_PUBLIC_SUFFIXES: &[&str] = &[
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.jp", "ne.jp", "com.br",
    "com.cn", "net.cn", "org.cn", "co.in", "co.kr", "com.tr", "com.ru", "net.ru", "org.ru",
    "spb.ru", "msk.ru", "co.nz", "com.mx", "com.ua", "org.ua", "net.ua",
];

const NOISE_EXACT_HOSTS: &[&str] = &[
    "localhost",
    "connectivitycheck.gstatic.com",
    "connectivitycheck.android.com",
    "clients3.google.com",
    "clients1.google.com",
    "captive.apple.com",
    "www.msftconnecttest.com",
    "msftconnecttest.com",
    "msftncsi.com",
    "time.android.com",
    "time.google.com",
    "pool.ntp.org",
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SiteVisitRecord {
    pub domain: String,
    pub root_domain: String,
    pub app_pkg: Option<String>,
    pub source: String,
    pub visits: u64,
    pub active_secs: u64,
    pub first_seen_ms: u64,
    pub last_seen_ms: u64,
}

#[derive(Debug, Default)]
pub struct SiteActivityTracker {
    enabled: AtomicBool,
    entries: Mutex<HashMap<(String, String), SiteVisitRecord>>,
}

impl SiteActivityTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    pub fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::Relaxed);
        if !enabled {
            self.entries.lock().clear();
        }
    }

    pub fn record_visit(&self, raw_domain: &str, app_pkg: Option<&str>, source: &str, now_ms: u64) {
        if !self.enabled.load(Ordering::Relaxed) {
            return;
        }
        let Some(domain) = sanitize_trackable_domain(raw_domain) else {
            return;
        };
        let root_domain = extract_root_domain(&domain);
        let clean_app = app_pkg
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "unknown");
        let app_key = clean_app.unwrap_or("").to_string();
        let key = (domain.clone(), app_key);

        let mut map = self.entries.lock();
        if let Some(entry) = map.get_mut(&key) {
            let gap_ms = now_ms.saturating_sub(entry.last_seen_ms);
            if gap_ms <= MAX_ACTIVE_GAP_MS {
                entry.active_secs = entry.active_secs.saturating_add(gap_ms / 1_000);
            }
            if gap_ms >= VISIT_COOLDOWN_MS {
                entry.visits = entry.visits.saturating_add(1);
            }
            entry.last_seen_ms = entry.last_seen_ms.max(now_ms);
            if source != "dns" && entry.source == "dns" {
                entry.source = source.to_string();
            }
            return;
        }

        if map.len() >= MAX_ENTRIES {
            if let Some(oldest_key) = map
                .iter()
                .min_by_key(|(_, rec)| rec.last_seen_ms)
                .map(|(k, _)| k.clone())
            {
                map.remove(&oldest_key);
            }
        }

        map.insert(
            key,
            SiteVisitRecord {
                domain,
                root_domain,
                app_pkg: clean_app.map(str::to_string),
                source: source.to_string(),
                visits: 1,
                active_secs: 0,
                first_seen_ms: now_ms,
                last_seen_ms: now_ms,
            },
        );
    }

    pub fn drain_records(&self) -> Vec<SiteVisitRecord> {
        let mut map = self.entries.lock();
        let mut out: Vec<SiteVisitRecord> = map.drain().map(|(_, v)| v).collect();
        out.sort_by_key(|r| r.last_seen_ms);
        out
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.lock().len()
    }
}

pub fn sanitize_trackable_domain(raw: &str) -> Option<String> {
    let norm = normalize_domain(raw);
    if norm.is_empty() || norm.len() > 253 || !norm.contains('.') || norm.contains(' ') {
        return None;
    }
    if norm.parse::<IpAddr>().is_ok() {
        return None;
    }
    if NOISE_EXACT_HOSTS.contains(&norm.as_str()) {
        return None;
    }
    if norm.ends_with(".local")
        || norm.ends_with(".internal")
        || norm.ends_with(".arpa")
        || norm.ends_with(".localhost")
        || norm.ends_with(".invalid")
        || norm.ends_with(".lan")
        || norm.ends_with(".home.arpa")
        || norm.ends_with(".localdomain")
    {
        return None;
    }
    if !norm
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_')
    {
        return None;
    }
    Some(norm)
}

pub fn extract_root_domain(domain: &str) -> String {
    let parts: Vec<&str> = domain.split('.').filter(|p| !p.is_empty()).collect();
    if parts.len() <= 2 {
        return parts.join(".");
    }
    let tail2 = format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1]);
    if TWO_PART_PUBLIC_SUFFIXES.contains(&tail2.as_str()) && parts.len() >= 3 {
        return format!(
            "{}.{}.{}",
            parts[parts.len() - 3],
            parts[parts.len() - 2],
            parts[parts.len() - 1]
        );
    }
    tail2
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_by_default_and_ignores_records() {
        let tracker = SiteActivityTracker::new();
        assert!(!tracker.is_enabled());
        tracker.record_visit("example.com", Some("org.mozilla.firefox"), "tls_sni", 1_000);
        assert_eq!(tracker.len(), 0);
        assert!(tracker.drain_records().is_empty());
    }

    #[test]
    fn filters_ips_noise_and_normalizes_domains() {
        let tracker = SiteActivityTracker::new();
        tracker.set_enabled(true);
        tracker.record_visit("1.1.1.1", None, "dns", 1_000);
        tracker.record_visit("2001:db8::1", None, "dns", 1_000);
        tracker.record_visit("localhost", None, "dns", 1_000);
        tracker.record_visit("printer.local", None, "dns", 1_000);
        tracker.record_visit("1.0.0.127.in-addr.arpa", None, "dns", 1_000);
        tracker.record_visit("connectivitycheck.gstatic.com", None, "http_host", 1_000);
        tracker.record_visit(
            "SUB.Example.CO.UK.",
            Some("com.android.chrome"),
            "tls_sni",
            1_000,
        );
        let recs = tracker.drain_records();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].domain, "sub.example.co.uk");
        assert_eq!(recs[0].root_domain, "example.co.uk");
        assert_eq!(recs[0].app_pkg.as_deref(), Some("com.android.chrome"));
        assert_eq!(recs[0].visits, 1);
    }

    #[test]
    fn counts_active_secs_and_cooldown_visits_and_upgrades_dns_source() {
        let tracker = SiteActivityTracker::new();
        tracker.set_enabled(true);
        tracker.record_visit("news.ycombinator.com", Some("com.browser"), "dns", 10_000);
        tracker.record_visit(
            "news.ycombinator.com",
            Some("com.browser"),
            "tls_sni",
            18_000,
        );
        tracker.record_visit(
            "news.ycombinator.com",
            Some("com.browser"),
            "tls_sni",
            40_000,
        );
        tracker.record_visit(
            "news.ycombinator.com",
            Some("com.browser"),
            "tls_sni",
            500_000,
        );
        let recs = tracker.drain_records();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].visits, 3);
        assert_eq!(recs[0].active_secs, 30);
        assert_eq!(recs[0].source, "tls_sni");
        assert!(tracker.drain_records().is_empty());
    }

    #[test]
    fn respects_max_entries_and_clears_on_disable() {
        let tracker = SiteActivityTracker::new();
        tracker.set_enabled(true);
        for i in 0..(MAX_ENTRIES + 25) {
            tracker.record_visit(&format!("host{i}.example.com"), None, "dns", i as u64 * 10);
        }
        assert_eq!(tracker.len(), MAX_ENTRIES);
        tracker.set_enabled(false);
        assert_eq!(tracker.len(), 0);
    }
}
