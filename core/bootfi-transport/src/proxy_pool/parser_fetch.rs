//! Opt-in `ProxyIP` / `EdgeTunnel` / generic HTTP proxy pool fetcher & health rotator.
//!
//! Security boundaries:
//! - Only `https://` source URLs are accepted (plain `http://` only for literal loopback IPs in tests).
//! - All resolved/parsed entries reject private/LAN/unspecified/mapped IPs via `is_private_or_lan_ip`.
//! - Responses are bounded (`<= 256 KiB`, `<= 512` entries) with explicit timeouts.
//! - Does NOT hardcode scraping of undocumented proprietary Opera Proxy APIs.

use crate::error::TransportError;
use crate::socket::SocketProtector;
use crate::tls::TlsClientProfile;
use crate::wss_relay::{dial_relay_stream, resolve_relay_candidates};
use crate::xhttp::{parse_xhttp_relay_url, read_http_body_bounded, read_http_response_head};
use bootfi_model::{is_private_or_lan_ip, LocalCompatProfile, TcpDesyncMode};
use std::net::IpAddr;
use std::time::Duration;
use tokio::io::AsyncWriteExt;

pub(super) const MAX_POOL_BODY_BYTES: usize = 256 * 1024;
pub(super) const MAX_POOL_ENTRIES: usize = 512;

/// One validated public proxy/edge endpoint imported from a user-supplied pool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyPoolEntry {
    pub host: String,
    pub port: u16,
}

impl ProxyPoolEntry {
    pub fn as_host_port(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// Parses plain-text or Base64-encoded proxy subscription URI lists (`vless://`, `hy2://`,
/// `hysteria2://`, `anytls://`, `tt://`, `socks5://`, `https://`), bounded to `<= 256 KiB` / `<= 512`.
pub fn parse_subscription_uris(raw: &str, max_entries: usize) -> Vec<String> {
    use base64::Engine as _;
    let cap = max_entries.clamp(1, MAX_POOL_ENTRIES);
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_POOL_BODY_BYTES {
        return Vec::new();
    }
    const SCHEMES: &[&str] = &[
        "vless://",
        "hy2://",
        "hysteria2://",
        "anytls://",
        "tt://",
        "socks5://",
        "socks5h://",
        "https://",
        "wss://",
    ];
    let has_plain_uri = SCHEMES.iter().any(|s| trimmed.contains(s));
    let decoded_owned;
    let body = if has_plain_uri {
        trimmed
    } else {
        let compact: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(&compact)
            .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(&compact))
            .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&compact));
        let Ok(b) = bytes else {
            return Vec::new();
        };
        decoded_owned = String::from_utf8_lossy(&b).into_owned();
        &decoded_owned
    };
    let mut out = Vec::new();
    for line in body.lines() {
        if out.len() >= cap {
            break;
        }
        let s = line.trim();
        if s.is_empty() || !SCHEMES.iter().any(|p| s.starts_with(p)) {
            continue;
        }
        // Reject literal private/LAN hosts inside URIs.
        if let Some((_, rest)) = s.split_once("://") {
            let authority_full = rest.split(['/', '?', '#']).next().unwrap_or("");
            let authority = authority_full
                .rsplit_once('@')
                .map(|(_, r)| r)
                .unwrap_or(authority_full);
            let host = if let Some(h) = authority
                .strip_prefix('[')
                .and_then(|r| r.split(']').next())
            {
                h
            } else {
                authority.split(':').next().unwrap_or("")
            };
            let lower_host = host.trim_end_matches('.').to_ascii_lowercase();
            if lower_host == "localhost"
                || lower_host.ends_with(".localhost")
                || lower_host.ends_with(".local")
                || lower_host.parse::<IpAddr>().is_ok_and(is_private_or_lan_ip)
            {
                continue;
            }
        }
        if !out.iter().any(|existing| existing == s) {
            out.push(s.to_string());
        }
    }
    out
}

/// Parses newline/comma/JSON-array lists of `ip[:port]` or `host[:port]` entries.
/// Rejects malformed lines and private/LAN literal IP addresses.
pub fn parse_proxy_pool_entries(
    raw: &str,
    default_port: u16,
    max_entries: usize,
) -> Vec<ProxyPoolEntry> {
    let cap = max_entries.clamp(1, MAX_POOL_ENTRIES);
    let mut out = Vec::new();
    let trimmed = raw.trim();

    let candidates: Vec<String> = if trimmed.starts_with('[') {
        serde_json::from_str::<Vec<String>>(trimmed).unwrap_or_default()
    } else {
        trimmed
            .lines()
            .flat_map(|line| {
                let before_comment = line.split('#').next().unwrap_or("");
                before_comment.split(',')
            })
            .map(str::trim)
            .map(str::to_string)
            .collect()
    };

    for item in candidates {
        if out.len() >= cap {
            break;
        }
        let s = item.trim();
        if s.is_empty() {
            continue;
        }
        let parsed = if let Some(rest) = s.strip_prefix('[') {
            rest.split_once(']').and_then(|(ip, tail)| {
                let port = tail
                    .strip_prefix(':')
                    .and_then(|p| p.parse::<u16>().ok())
                    .filter(|&p| p > 0)
                    .unwrap_or(default_port);
                ip.parse::<IpAddr>()
                    .ok()
                    .filter(|a| !is_private_or_lan_ip(*a))
                    .map(|a| ProxyPoolEntry {
                        host: a.to_string(),
                        port,
                    })
            })
        } else if let Some((h, p)) = s.rsplit_once(':') {
            if !h.is_empty() && !h.contains(':') {
                p.parse::<u16>().ok().filter(|&n| n > 0).and_then(|port| {
                    if let Ok(ip) = h.parse::<IpAddr>() {
                        (!is_private_or_lan_ip(ip)).then(|| ProxyPoolEntry {
                            host: ip.to_string(),
                            port,
                        })
                    } else if is_valid_pool_hostname(h) {
                        Some(ProxyPoolEntry {
                            host: h.to_ascii_lowercase(),
                            port,
                        })
                    } else {
                        None
                    }
                })
            } else {
                s.parse::<IpAddr>()
                    .ok()
                    .filter(|a| !is_private_or_lan_ip(*a))
                    .map(|a| ProxyPoolEntry {
                        host: a.to_string(),
                        port: default_port,
                    })
            }
        } else if let Ok(ip) = s.parse::<IpAddr>() {
            (!is_private_or_lan_ip(ip)).then(|| ProxyPoolEntry {
                host: ip.to_string(),
                port: default_port,
            })
        } else if is_valid_pool_hostname(s) {
            Some(ProxyPoolEntry {
                host: s.to_ascii_lowercase(),
                port: default_port,
            })
        } else {
            None
        };

        if let Some(entry) = parsed {
            if !out.contains(&entry) {
                out.push(entry);
            }
        }
    }
    out
}

pub(super) fn is_valid_pool_hostname(raw: &str) -> bool {
    let trimmed = raw.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 || !trimmed.contains('.') {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
        || lower.ends_with(".lan")
        || lower.ends_with(".home.arpa")
    {
        return false;
    }
    lower.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

/// Appends an `EdgeTunnel`-style `proxyip=HOST:PORT` hint onto a `wss://`/`https://` worker URL.
pub fn build_edgetunnel_worker_url(base_url: &str, entry: &ProxyPoolEntry) -> String {
    let clean = base_url.trim().trim_end_matches('&');
    let has_path_slash = clean
        .split_once("://")
        .is_some_and(|(_, r)| r.split(['?', '#']).next().is_some_and(|a| a.contains('/')));
    let with_slash = if !has_path_slash && !clean.contains('?') {
        format!("{clean}/")
    } else if !has_path_slash {
        let (head, tail) = clean.split_once('?').unwrap_or((clean, ""));
        format!("{head}/?{tail}")
    } else {
        clean.to_string()
    };
    let sep = if with_slash.contains('?') { '&' } else { '?' };
    format!("{with_slash}{sep}proxyip={}", entry.as_host_port())
}

/// Input parameters for `fetch_proxy_pool`.
pub struct ProxyPoolFetchReq<'a> {
    pub source_url: &'a str,
    pub default_port: u16,
    pub max_entries: usize,
    pub sni_override: Option<&'a str>,
    pub auth_token: Option<&'a str>,
    pub desync_mode: TcpDesyncMode,
    pub allow_ipv6: bool,
    pub timeout: Duration,
}

/// Fetches and validates a remote proxy/ProxyIP pool list over HTTPS (or literal loopback HTTP in tests).
pub async fn fetch_proxy_pool(
    req: ProxyPoolFetchReq<'_>,
    protector: &dyn SocketProtector,
) -> Result<Vec<ProxyPoolEntry>, TransportError> {
    let ProxyPoolFetchReq {
        source_url,
        default_port,
        max_entries,
        sni_override,
        auth_token,
        desync_mode,
        allow_ipv6,
        timeout,
    } = req;
    let parsed = parse_xhttp_relay_url(source_url)?;
    let (addrs, _, _) = resolve_relay_candidates(
        &parsed.host,
        parsed.port,
        allow_ipv6,
        None,
        timeout,
        protector,
    )
    .await?;
    let tls = TlsClientProfile {
        alpn_http11: true,
        ..TlsClientProfile::default()
    };
    let sni = sni_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&parsed.host);
    let auth_hdr = match auth_token.map(str::trim).filter(|t| !t.is_empty()) {
        Some(t) => {
            if t.bytes().any(|b| b < 0x20 || b == 0x7f) {
                return Err(TransportError::InvalidConfig(
                    "ProxyPool auth token contains control characters".to_string(),
                ));
            }
            format!("Authorization: Bearer {t}\r\n")
        }
        None => String::new(),
    };
    let req_target_buf = source_url.split_once("://").and_then(|(_, r)| {
        let idx = r.find(['/', '?'])?;
        let raw_tail = r[idx..].split('#').next().unwrap_or(&r[idx..]);
        if raw_tail.is_empty() {
            None
        } else if raw_tail.starts_with('?') {
            Some(format!("/{raw_tail}"))
        } else {
            Some(raw_tail.to_string())
        }
    });
    let req_target = req_target_buf.as_deref().unwrap_or(&parsed.base_path);

    let mut last_err = TransportError::Protocol("proxy pool source unreachable".to_string());
    for (addr, _, _) in addrs.into_iter().take(4) {
        let mut stream = match dial_relay_stream(
            crate::wss_relay::DialRelayStreamReq {
                addr,
                use_tls: parsed.use_tls,
                sni,
                tls_profile: &tls,
                compat: &LocalCompatProfile::default(),
                desync_mode,
                outer_desync_override: None,
                allow_outer_desync_cascade: true,
                timeout,
            },
            protector,
        )
        .await
        {
            Ok((s, _)) => s,
            Err(e @ TransportError::TlsCert(_)) => return Err(e),
            Err(e) => {
                last_err = e;
                continue;
            }
        };
        let req = format!(
            "GET {req_target} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nAccept: text/plain, application/json\r\n{auth_hdr}\r\n",
            parsed.host_header()
        );
        if let Err(e) = tokio::time::timeout(timeout, async {
            stream.write_all(req.as_bytes()).await?;
            stream.flush().await
        })
        .await
        .map_err(|_| TransportError::Timeout("proxy pool GET timed out".to_string()))
        .and_then(|r| r.map_err(TransportError::Io))
        {
            last_err = e;
            continue;
        }
        let head = match read_http_response_head(&mut stream, timeout, "ProxyPool").await {
            Ok(h) => h,
            Err(e) => {
                last_err = e;
                continue;
            }
        };
        if head.status == 401 || head.status == 403 {
            return Err(TransportError::Auth(format!(
                "ProxyPool rejected credentials (HTTP {})",
                head.status
            )));
        }
        if head.status != 200 {
            last_err = TransportError::Protocol(format!(
                "ProxyPool unexpected HTTP status {}",
                head.status
            ));
            continue;
        }
        let body = match read_http_body_bounded(
            &mut stream,
            &head,
            MAX_POOL_BODY_BYTES,
            timeout,
            "ProxyPool",
        )
        .await
        {
            Ok(b) => b,
            Err(e) => {
                last_err = e;
                continue;
            }
        };
        let text = String::from_utf8_lossy(&body);
        let mut entries = parse_proxy_pool_entries(&text, default_port, max_entries);
        if !allow_ipv6 {
            entries.retain(|e| e.host.parse::<IpAddr>().map_or(true, |ip| ip.is_ipv4()));
        }
        if entries.is_empty() {
            return Err(TransportError::InvalidConfig(
                "ProxyPool returned zero valid public entries".to_string(),
            ));
        }
        return Ok(entries);
    }
    Err(last_err)
}
