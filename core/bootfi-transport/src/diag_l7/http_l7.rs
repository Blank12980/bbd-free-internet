use crate::diagnostics::evaluate_http_body_probe_completion;
use bootfi_model::{BlockRootCause, DomainProbeSpec};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub(super) const L7_PROBE_CAP_BYTES: usize = 65_536;

pub(super) const DEFAULT_GEO_MARKERS: &[&str] = &[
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
    /// Stage 2.4: `Some(true)` if >= 64 KiB received cleanly, `Some(false)` if truncated/stalled,
    /// `None` if response completed cleanly with < 64 KiB (freeze resistance unverified).
    pub body_verified_64kb: Option<bool>,
    pub ttfb_ms: Option<u32>,
    pub throughput_kbps: Option<u32>,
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
            body_verified_64kb: None,
            ttfb_ms: None,
            throughput_kbps: None,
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
            body_verified_64kb: None,
            ttfb_ms: None,
            throughput_kbps: None,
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
            body_verified_64kb: None,
            ttfb_ms: None,
            throughput_kbps: None,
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
                    // Strip userinfo@ so `http://example.com@block.isp/` exposes the real host.
                    let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
                    let host = if let Some(after_bracket) = host_port.strip_prefix('[') {
                        after_bracket
                            .split_once(']')
                            .map_or(host_port, |(ip, _)| ip)
                    } else {
                        host_port.split_once(':').map_or(host_port, |(h, _)| h)
                    }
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
            body_verified_64kb: None,
            ttfb_ms: None,
            throughput_kbps: None,
            stalled_16k: false,
            http_dpi_redirect: false,
            root_cause: BlockRootCause::ServiceGeoBlocked,
            detail: format!("Service geo-blocked (HTTP {})", status.unwrap_or(403)),
        };
    }

    let isp_redirect_labels = ["warning", "block", "zapret", "eais", "rkn"];
    let is_cross_origin = redirect_host.is_some_and(|rh| {
        !rh.is_empty() && !rh.eq_ignore_ascii_case(expected_host.trim_end_matches('.'))
    });
    let cross_origin_isp_host = is_cross_origin
        && redirect_host.is_some_and(|rh| {
            rh.split('.')
                .any(|label| isp_redirect_labels.contains(&label))
        });
    if cross_origin_isp_host || (is_cross_origin && path_has(&isp_redirect_labels)) {
        return L7ProbeOutcome {
            retry_after: None,
            ok: false,
            http_status: status,
            body_kb,
            body_verified_64kb: None,
            ttfb_ms: None,
            throughput_kbps: None,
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
            body_verified_64kb: None,
            ttfb_ms: None,
            throughput_kbps: None,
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
    // Stage 2.4: Any incomplete body with silence/reset after headers (not just 15–17 KB) is a stall.
    let stalled_16k = !complete && body_len >= 4_096;
    let body_verified_64kb = if !spec.check_body_20kb {
        None
    } else if !complete {
        Some(false)
    } else if raw.len() >= L7_PROBE_CAP_BYTES {
        Some(true)
    } else {
        // Response finished cleanly but was shorter than 64 KiB -> freeze resistance not verified.
        None
    };
    L7ProbeOutcome {
        retry_after: None,
        ok: complete,
        http_status: status,
        body_kb,
        body_verified_64kb,
        ttfb_ms: None,
        throughput_kbps: None,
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
            if body_verified_64kb == Some(true) {
                format!("L7 HTTP {} OK (64 KB verified)", status.unwrap_or_default())
            } else if spec.check_body_20kb {
                format!(
                    "L7 HTTP {} OK ({body_kb} KB, 64 KB not verified)",
                    status.unwrap_or_default()
                )
            } else {
                format!("L7 HTTP {} OK", status.unwrap_or_default())
            }
        } else {
            format!("Incomplete HTTP body after {body_len} bytes")
        },
    }
}

/// Builds an HTTP/1.1 GET probe request including standard browser Fetch Metadata headers
/// so CDN edges (e.g. Meta/WhatsApp) treat it like a normal navigation request.
pub fn build_l7_http_get_request(host: &str, path: &str) -> String {
    let clean_host: String = host
        .chars()
        .filter(|c| !c.is_control() && !c.is_ascii_whitespace())
        .collect();
    let raw_path = if path.trim().is_empty() { "/" } else { path };
    let clean_path: String = raw_path
        .chars()
        .filter(|c| !c.is_control() && *c != '\r' && *c != '\n')
        .collect();
    let norm_path = if clean_path.is_empty() {
        "/"
    } else if clean_path.starts_with('/') {
        clean_path.as_str()
    } else {
        "/"
    };
    format!(
        "GET {norm_path} HTTP/1.1\r\nHost: {clean_host}\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36\r\nAccept: text/html,application/json;q=0.9,*/*;q=0.8\r\nAccept-Language: en-US,en;q=0.9\r\nAccept-Encoding: identity\r\nSec-Fetch-Dest: document\r\nSec-Fetch-Mode: navigate\r\nSec-Fetch-Site: none\r\nConnection: close\r\n\r\n"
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
                ttfb_ms: None,
                throughput_kbps: None,
                stalled_16k: false,
                body_verified_64kb: None,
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
                ttfb_ms: None,
                throughput_kbps: None,
                stalled_16k: false,
                body_verified_64kb: None,
                http_dpi_redirect: false,
                root_cause: BlockRootCause::Inconclusive,
                detail: format!("HTTP request write failed: {e}"),
            };
        }
    }

    let req_sent_at = tokio::time::Instant::now();
    let mut first_byte_at: Option<tokio::time::Instant> = None;
    let mut raw = Vec::with_capacity(L7_PROBE_CAP_BYTES.min(32_768));
    let mut buf = [0u8; 4096];
    let deadline = req_sent_at + timeout;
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
                    ttfb_ms: None,
                    throughput_kbps: None,
                    stalled_16k: false,
                    body_verified_64kb: None,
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
            Ok(Ok(n)) => {
                if first_byte_at.is_none() {
                    first_byte_at = Some(tokio::time::Instant::now());
                }
                raw.extend_from_slice(&buf[..n]);
            }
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
                        ttfb_ms: None,
                        throughput_kbps: None,
                        stalled_16k: false,
                        body_verified_64kb: None,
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
                        ttfb_ms: None,
                        throughput_kbps: None,
                        stalled_16k: false,
                        body_verified_64kb: None,
                        http_dpi_redirect: false,
                        root_cause: BlockRootCause::Inconclusive,
                        detail: "L7 HTTP read timed out".to_string(),
                    };
                }
                break;
            }
        }
    }

    let read_done_at = tokio::time::Instant::now();
    let ttfb_ms = first_byte_at.map(|ts| {
        ts.saturating_duration_since(req_sent_at)
            .as_millis()
            .min(u128::from(u32::MAX)) as u32
    });
    let body_bytes = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map_or(0usize, |p| raw.len().saturating_sub(p + 4));
    let body_read_ms = first_byte_at
        .map(|ts| read_done_at.saturating_duration_since(ts).as_millis() as u64)
        .unwrap_or(0);
    let throughput_kbps = if body_bytes >= 8_192 && body_read_ms > 0 {
        let kbps = (body_bytes as u64).saturating_mul(8) / body_read_ms;
        Some(kbps.min(u64::from(u32::MAX)) as u32)
    } else {
        None
    };

    let mut outcome = classify_l7_http_response(&raw, host, spec, eof);
    outcome.ttfb_ms = ttfb_ms;
    outcome.throughput_kbps = throughput_kbps;
    if outcome.ok && spec.check_body_20kb && throughput_kbps.is_some_and(|k| k < 80) {
        outcome.ok = false;
        outcome.stalled_16k = true;
        outcome.body_verified_64kb = Some(false);
        outcome.root_cause = BlockRootCause::PathDpi16kThrottle;
        outcome.detail = format!(
            "Severely throttled body ({} kbps, TTFB {} ms)",
            throughput_kbps.unwrap_or(0),
            ttfb_ms.unwrap_or(0)
        );
    }
    outcome
}
