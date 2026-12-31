//! DPI-resilient and node-aware HTTPS/HTTP client for control-plane calls made by BootFI itself
//! (such as Cloudflare API v4 provisioning), bypassing Android's VPN self-exclusion.

mod external;
#[cfg(test)]
mod tests;

use self::external::{
    dial_via_external_node, is_external_http_node, node_matches_target_host, tls_http11_profile,
    ExternalDialReq,
};
use crate::cloudflare_edge::is_cloudflare_ip;
use crate::diag_l7::parse_desync_strategy_name;
use crate::error::TransportError;
use crate::local_compat::{
    resolve_strategy, strategy_name, strategy_tcp_mss, strategy_tcp_window_clamp,
    DesyncFirstWriteStream, DesyncStrategy,
};
use crate::socket::{connect_tcp_protected, connect_tcp_protected_with_opts, SharedProtector};
use crate::tls::connect_tls_stream;
use crate::wss_relay::{
    allow_test_loopback, parse_authority, resolve_relay_addrs_with_policy, AsyncIoStream,
};
use crate::xhttp::{read_http_body_bounded, read_http_response_head};
use base64::Engine as _;
use bootfi_model::{
    is_private_or_lan_ip, LocalCompatProfile, NodeConfig, NodeKind, ProfileConfig, SecretBundle,
    TcpDesyncMode,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;

pub const MAX_RESILIENT_HTTP_BODY_BYTES: usize = 512 * 1024;
const SMALL_BODY_PLAIN_THRESHOLD_BYTES: usize = 8 * 1024;
const DEFAULT_TIMEOUT_MS: u64 = 15_000;
const MIN_TIMEOUT_MS: u64 = 1_000;
const MAX_TIMEOUT_MS: u64 = 60_000;
const MAX_HEADER_COUNT: usize = 48;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResilientHttpRequest {
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body_b64: Option<String>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default)]
    pub prefer_desync: bool,
    #[serde(default)]
    pub preferred_strategy: Option<String>,
    #[serde(default = "default_true")]
    pub allow_external_nodes: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResilientHttpResponse {
    pub ok: bool,
    pub status_code: u16,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body_b64: String,
    #[serde(default)]
    pub via: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
}

impl ResilientHttpResponse {
    fn fail(msg: impl Into<String>) -> Self {
        Self {
            ok: false,
            status_code: 0,
            headers: BTreeMap::new(),
            body_b64: String::new(),
            via: None,
            error: Some(sanitize_error_text(&msg.into())),
        }
    }
}

fn default_timeout_ms() -> u64 {
    DEFAULT_TIMEOUT_MS
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedTargetUrl {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) request_target: String,
    pub(crate) use_tls: bool,
}

impl ParsedTargetUrl {
    fn host_header(&self) -> String {
        let h = if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if (self.use_tls && self.port == 443) || (!self.use_tls && self.port == 80) {
            h
        } else {
            format!("{h}:{}", self.port)
        }
    }
}

pub(crate) fn parse_resilient_http_url(raw: &str) -> Result<ParsedTargetUrl, TransportError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 2048
        || trimmed.bytes().any(|b| b.is_ascii_whitespace() || b < 0x20)
    {
        return Err(TransportError::InvalidConfig(
            "empty or malformed HTTP URL".to_string(),
        ));
    }
    let (use_tls, default_port, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, 443u16, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, 80u16, r)
    } else {
        return Err(TransportError::InvalidConfig(
            "URL must use https://".to_string(),
        ));
    };

    let (authority, tail) = match rest.find(['/', '?', '#']) {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(TransportError::InvalidConfig(
            "URL authority must not be empty or contain userinfo".to_string(),
        ));
    }
    let (host, port) = parse_authority(authority, default_port)?;
    let lower_host = host.trim_end_matches('.').to_ascii_lowercase();
    if let Ok(ip) = lower_host.parse::<IpAddr>() {
        let loopback_allowed = allow_test_loopback(ip);
        if is_private_or_lan_ip(ip) && !loopback_allowed {
            return Err(TransportError::InvalidConfig(format!(
                "refusing private/LAN target IP {ip}"
            )));
        }
        if !use_tls && !loopback_allowed {
            return Err(TransportError::InvalidConfig(
                "plain http:// is allowed only for loopback tests".to_string(),
            ));
        }
    } else {
        if !use_tls {
            return Err(TransportError::InvalidConfig(
                "plain http:// is allowed only for loopback tests".to_string(),
            ));
        }
        if lower_host == "localhost"
            || lower_host.ends_with(".localhost")
            || lower_host.ends_with(".local")
            || lower_host.ends_with(".internal")
            || lower_host.ends_with(".lan")
            || lower_host.ends_with(".home.arpa")
        {
            return Err(TransportError::InvalidConfig(format!(
                "refusing local hostname '{lower_host}'"
            )));
        }
    }

    let no_frag = tail.split('#').next().unwrap_or("/");
    let request_target = if no_frag.is_empty() {
        "/".to_string()
    } else if no_frag.starts_with('?') {
        format!("/{no_frag}")
    } else {
        no_frag.to_string()
    };
    Ok(ParsedTargetUrl {
        host,
        port,
        request_target,
        use_tls,
    })
}

fn validate_method(raw: &str) -> Result<String, TransportError> {
    let m = raw.trim().to_ascii_uppercase();
    match m.as_str() {
        "GET" | "POST" | "PUT" | "DELETE" | "PATCH" | "HEAD" => Ok(m),
        _ => Err(TransportError::InvalidConfig(format!(
            "unsupported HTTP method '{m}'"
        ))),
    }
}

fn sanitize_error_text(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_control() || c == '\r' || c == '\n' {
                ' '
            } else {
                c
            }
        })
        .take(220)
        .collect::<String>()
        .trim()
        .to_string()
}

fn build_http11_request_bytes(
    method: &str,
    parsed: &ParsedTargetUrl,
    headers: &BTreeMap<String, String>,
    body: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(256 + body.len());
    out.extend_from_slice(format!("{method} {} HTTP/1.1\r\n", parsed.request_target).as_bytes());
    out.extend_from_slice(format!("Host: {}\r\n", parsed.host_header()).as_bytes());
    let mut header_count = 0usize;
    let mut has_ua = false;
    for (k, v) in headers {
        if header_count >= MAX_HEADER_COUNT {
            break;
        }
        let ck = k.trim();
        let cv = v.trim();
        if ck.is_empty()
            || ck.bytes().any(|b| b <= 0x20 || b == b':' || b == 0x7f)
            || cv.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
        {
            continue;
        }
        let lk = ck.to_ascii_lowercase();
        if matches!(
            lk.as_str(),
            "host" | "content-length" | "connection" | "transfer-encoding"
        ) {
            continue;
        }
        if lk == "user-agent" {
            has_ua = true;
        }
        out.extend_from_slice(format!("{ck}: {cv}\r\n").as_bytes());
        header_count += 1;
    }
    if !has_ua {
        out.extend_from_slice(b"User-Agent: BootFI-ResilientHttp/1.0\r\n");
    }
    if !body.is_empty() || matches!(method, "PUT" | "POST" | "PATCH") {
        out.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
    }
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    out.extend_from_slice(body);
    out
}

async fn execute_http_exchange<S: AsyncIoStream>(
    stream: &mut S,
    method: &str,
    parsed: &ParsedTargetUrl,
    headers: &BTreeMap<String, String>,
    body: &[u8],
    timeout: Duration,
) -> Result<(u16, BTreeMap<String, String>, Vec<u8>), TransportError> {
    let raw_req = build_http11_request_bytes(method, parsed, headers, body);
    tokio::time::timeout(timeout, async {
        stream.write_all(&raw_req).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| TransportError::Timeout("HTTP request write timed out".to_string()))??;

    let head = read_http_response_head(stream, timeout, "resilient-http").await?;
    let mut resp_headers = BTreeMap::new();
    for (k, v) in &head.headers {
        resp_headers.entry(k.clone()).or_insert_with(|| v.clone());
    }
    let resp_body = if method == "HEAD" || head.status == 204 || head.status == 304 {
        Vec::new()
    } else {
        read_http_body_bounded(
            stream,
            &head,
            MAX_RESILIENT_HTTP_BODY_BYTES,
            timeout,
            "resilient-http",
        )
        .await?
    };
    Ok((head.status, resp_headers, resp_body))
}

fn pick_compat_profile(
    profile: Option<&ProfileConfig>,
    target_host: &str,
    addrs: &[SocketAddr],
) -> LocalCompatProfile {
    let lower = target_host.trim_end_matches('.').to_ascii_lowercase();
    let cf_target = lower == "cloudflare.com"
        || lower.ends_with(".cloudflare.com")
        || lower.ends_with(".workers.dev")
        || addrs.iter().any(|a| is_cloudflare_ip(a.ip()));
    if let Some(cfg) = profile {
        let preferred_id = if cf_target {
            "compat_discord"
        } else {
            "compat_video"
        };
        if let Some(NodeKind::LocalCompat(c)) = cfg
            .nodes
            .iter()
            .find(|n| n.enabled && n.id == preferred_id)
            .map(|n| &n.kind)
        {
            return c.clone();
        }
        if let Some(NodeKind::LocalCompat(c)) = cfg
            .nodes
            .iter()
            .find(|n| n.enabled && n.id == "compat_video")
            .map(|n| &n.kind)
        {
            return c.clone();
        }
        for n in cfg.nodes.iter().filter(|n| n.enabled) {
            if let NodeKind::LocalCompat(c) = &n.kind {
                return c.clone();
            }
        }
    }
    LocalCompatProfile::default()
}

pub(crate) fn build_resilient_attempt_plan(
    prefer_desync: bool,
    body_len: usize,
    preferred_strategy: Option<&str>,
    compat: &LocalCompatProfile,
) -> Vec<Option<DesyncStrategy>> {
    let mut plan: Vec<Option<DesyncStrategy>> = Vec::with_capacity(11);
    let mut push_unique = |item: Option<DesyncStrategy>| {
        if !plan.contains(&item) {
            plan.push(item);
        }
    };
    if let Some(pref) = preferred_strategy.and_then(parse_desync_strategy_name) {
        push_unique(Some(pref));
    }
    let plain_first = !prefer_desync && body_len < SMALL_BODY_PLAIN_THRESHOLD_BYTES;
    if plain_first {
        push_unique(None);
    }
    if compat.desync_mode != TcpDesyncMode::Auto {
        push_unique(Some(resolve_strategy(compat.desync_mode, None)));
    }
    const TSPU_16KB_CASCADE: [DesyncStrategy; 8] = [
        DesyncStrategy::FakeTtlTlsRec,
        DesyncStrategy::WinClampMssDisorder,
        DesyncStrategy::DisorderEarlyTwoOob,
        DesyncStrategy::StmsTinySplit,
        DesyncStrategy::FakeTtlOob,
        DesyncStrategy::RawSplitSni,
        DesyncStrategy::RawOobSni,
        DesyncStrategy::EarlyTwoHold,
    ];
    for s in TSPU_16KB_CASCADE {
        push_unique(Some(s));
    }
    if !plain_first {
        push_unique(None);
    }
    plan
}

fn ok_response(
    status: u16,
    headers: BTreeMap<String, String>,
    bytes: &[u8],
    via: String,
) -> ResilientHttpResponse {
    ResilientHttpResponse {
        ok: true,
        status_code: status,
        headers,
        body_b64: base64::engine::general_purpose::STANDARD.encode(bytes),
        via: Some(via),
        error: None,
    }
}

/// Executes an HTTP/HTTPS request directly through BootFI's protected sockets, optional active
/// external nodes, and `LocalCompat` DPI desync cascade (bypassing Android VPN self-exclusion).
pub async fn execute_resilient_http_request(
    req: ResilientHttpRequest,
    profile: Option<&ProfileConfig>,
    secrets: Option<&SecretBundle>,
    protector: SharedProtector,
) -> ResilientHttpResponse {
    let method = match validate_method(&req.method) {
        Ok(m) => m,
        Err(e) => return ResilientHttpResponse::fail(e.to_string()),
    };
    let parsed = match parse_resilient_http_url(&req.url) {
        Ok(p) => p,
        Err(e) => return ResilientHttpResponse::fail(e.to_string()),
    };
    let body = match req.body_b64.as_deref().filter(|s| !s.is_empty()) {
        Some(b64) => match base64::engine::general_purpose::STANDARD.decode(b64) {
            Ok(bytes) if bytes.len() <= MAX_RESILIENT_HTTP_BODY_BYTES => bytes,
            Ok(_) => {
                return ResilientHttpResponse::fail(format!(
                    "request body exceeds {MAX_RESILIENT_HTTP_BODY_BYTES} bytes"
                ));
            }
            Err(e) => return ResilientHttpResponse::fail(format!("invalid body_b64: {e}")),
        },
        None => Vec::new(),
    };

    let total_timeout = Duration::from_millis(req.timeout_ms.clamp(MIN_TIMEOUT_MS, MAX_TIMEOUT_MS));
    let deadline = Instant::now() + total_timeout;
    let allow_ipv6 = profile.map(|p| p.allow_ipv6).unwrap_or(true);
    let empty_secrets = SecretBundle::default();
    let active_secrets = secrets.unwrap_or(&empty_secrets);
    let base_compat = pick_compat_profile(profile, &parsed.host, &[]);
    let tls_profile = tls_http11_profile();

    if !parsed.use_tls {
        let Ok(addr_ip) = parsed.host.parse::<IpAddr>() else {
            return ResilientHttpResponse::fail("non-IP plain HTTP rejected");
        };
        let sa = SocketAddr::new(addr_ip, parsed.port);
        let mut tcp = match connect_tcp_protected(sa, total_timeout, protector.as_ref(), true).await
        {
            Ok(s) => s,
            Err(e) => return ResilientHttpResponse::fail(e.to_string()),
        };
        return match execute_http_exchange(
            &mut tcp,
            &method,
            &parsed,
            &req.headers,
            &body,
            total_timeout,
        )
        .await
        {
            Ok((status, headers, bytes)) => {
                ok_response(status, headers, &bytes, "direct".to_string())
            }
            Err(e) => ResilientHttpResponse::fail(e.to_string()),
        };
    }

    let mut tried: Vec<String> = Vec::new();
    let mut last_err = String::from("no reachable path");

    // Path 1: Active external nodes in priority order.
    if req.allow_external_nodes {
        if let Some(cfg) = profile {
            let mut ext_nodes: Vec<&NodeConfig> = cfg
                .nodes
                .iter()
                .filter(|n| is_external_http_node(n) && !node_matches_target_host(n, &parsed.host))
                .collect();
            ext_nodes.sort_by_key(|n| n.priority);
            for node in ext_nodes {
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem < Duration::from_millis(500) {
                    break;
                }
                let node_timeout = rem.min(Duration::from_secs(10));
                let dial_req = ExternalDialReq {
                    node,
                    secrets: active_secrets,
                    compat: &base_compat,
                    target_host: &parsed.host,
                    target_port: parsed.port,
                    allow_ipv6,
                    timeout: node_timeout,
                };
                let stream = match dial_via_external_node(dial_req, Arc::clone(&protector)).await {
                    Ok(s) => s,
                    Err(e) => {
                        tried.push(format!("node:{}", node.id));
                        last_err = e.to_string();
                        continue;
                    }
                };
                let rem_tls = deadline
                    .saturating_duration_since(Instant::now())
                    .min(node_timeout);
                let mut tls =
                    match connect_tls_stream(stream, &parsed.host, &tls_profile, rem_tls).await {
                        Ok(s) => s,
                        Err(e) => {
                            tried.push(format!("node:{}", node.id));
                            last_err = e.to_string();
                            continue;
                        }
                    };
                let rem_io = deadline
                    .saturating_duration_since(Instant::now())
                    .min(node_timeout);
                match execute_http_exchange(&mut tls, &method, &parsed, &req.headers, &body, rem_io)
                    .await
                {
                    Ok((status, headers, bytes)) => {
                        return ok_response(status, headers, &bytes, format!("node:{}", node.id));
                    }
                    Err(e) => {
                        tried.push(format!("node:{}", node.id));
                        last_err = e.to_string();
                    }
                }
            }
        }
    }

    // Path 2: Protected direct + LocalCompat DPI desync cascade.
    let dns_rem = deadline
        .saturating_duration_since(Instant::now())
        .min(Duration::from_secs(6));
    let addrs = match resolve_relay_addrs_with_policy(
        &parsed.host,
        parsed.port,
        allow_ipv6,
        dns_rem,
        protector.as_ref(),
        true,
    )
    .await
    {
        Ok(list) if !list.is_empty() => list,
        Ok(_) => return ResilientHttpResponse::fail("DNS returned no addresses"),
        Err(e) => {
            return ResilientHttpResponse::fail(format!(
                "DNS failed ({}); tried: {}",
                e,
                tried.join(",")
            ));
        }
    };

    let compat = pick_compat_profile(profile, &parsed.host, &addrs);
    let plan = build_resilient_attempt_plan(
        req.prefer_desync,
        body.len(),
        req.preferred_strategy.as_deref(),
        &compat,
    );
    let plain_first = !req.prefer_desync && body.len() < SMALL_BODY_PLAIN_THRESHOLD_BYTES;

    for (idx, attempt) in plan.into_iter().enumerate() {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem < Duration::from_millis(600) {
            break;
        }
        let step_cap = if attempt.is_none() && plain_first {
            Duration::from_secs(6)
        } else {
            Duration::from_secs(9)
        };
        let step_timeout = rem.min(step_cap);
        let addr = addrs[idx % addrs.len()];
        let label = match attempt {
            Some(s) => format!("desync:{}", strategy_name(s)),
            None => "direct".to_string(),
        };
        let result = match attempt {
            Some(strategy) => {
                let mss = strategy_tcp_mss(strategy, &compat);
                let win_clamp = strategy_tcp_window_clamp(strategy);
                match connect_tcp_protected_with_opts(
                    addr,
                    step_timeout,
                    protector.as_ref(),
                    true,
                    mss,
                    win_clamp,
                )
                .await
                {
                    Ok(tcp) => {
                        let wrapped =
                            DesyncFirstWriteStream::with_strategy(tcp, compat.clone(), strategy);
                        let rem_tls = deadline
                            .saturating_duration_since(Instant::now())
                            .min(step_timeout);
                        match connect_tls_stream(wrapped, &parsed.host, &tls_profile, rem_tls).await
                        {
                            Ok(mut tls) => {
                                let rem_io = deadline
                                    .saturating_duration_since(Instant::now())
                                    .min(step_timeout);
                                execute_http_exchange(
                                    &mut tls,
                                    &method,
                                    &parsed,
                                    &req.headers,
                                    &body,
                                    rem_io,
                                )
                                .await
                            }
                            Err(e) => Err(e),
                        }
                    }
                    Err(e) => Err(e),
                }
            }
            None => match connect_tcp_protected(addr, step_timeout, protector.as_ref(), true).await
            {
                Ok(tcp) => {
                    let rem_tls = deadline
                        .saturating_duration_since(Instant::now())
                        .min(step_timeout);
                    match connect_tls_stream(tcp, &parsed.host, &tls_profile, rem_tls).await {
                        Ok(mut tls) => {
                            let rem_io = deadline
                                .saturating_duration_since(Instant::now())
                                .min(step_timeout);
                            execute_http_exchange(
                                &mut tls,
                                &method,
                                &parsed,
                                &req.headers,
                                &body,
                                rem_io,
                            )
                            .await
                        }
                        Err(e) => Err(e),
                    }
                }
                Err(e) => Err(e),
            },
        };
        match result {
            Ok((status, headers, bytes)) => return ok_response(status, headers, &bytes, label),
            Err(e) => {
                tried.push(label);
                last_err = e.to_string();
            }
        }
    }

    let summary = if tried.is_empty() {
        last_err
    } else {
        format!("{last_err} [tried: {}]", tried.join(","))
    };
    ResilientHttpResponse::fail(summary)
}
